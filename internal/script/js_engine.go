//go:build !slim || js

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- user-facing script hash.md5 helper
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- user-facing script hash.sha1 helper
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dop251/goja"
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/convert"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

type jsCompiled struct {
	prog   *goja.Program
	libs   map[string]*goja.Program
	entry  string
	sem    chan struct{}
	closed atomic.Bool
}

func (j *jsCompiled) close() {
	if j != nil {
		j.closed.Store(true)
	}
}

func compileJSProgram(name, code string) (*goja.Program, error) {
	prog, err := goja.Compile(name, code, false)
	if err != nil {
		line := extractJSParseLine(err)
		return nil, &Error{
			Kind:    ErrSyntax,
			Script:  name,
			Line:    line,
			Message: err.Error(),
			Cause:   err,
		}
	}
	return prog, nil
}

func parserErrLineCol(err error) (int, int) {
	posOf := func(pe *parser.Error) (int, int) {
		if pe != nil && pe.File != nil {
			pos := pe.File.Position(pe.Offset)
			if pos.Line > 0 {
				return pos.Line, pos.Column
			}
		}
		return 1, 1
	}
	var pePtr *parser.Error
	if errors.As(err, &pePtr) {
		return posOf(pePtr)
	}
	var peVal parser.Error
	if errors.As(err, &peVal) {
		return posOf(&peVal)
	}
	var pel parser.ErrorList
	if errors.As(err, &pel) && len(pel) > 0 && pel[0] != nil {
		return posOf(pel[0])
	}
	return 0, 0
}

func extractJSParseLine(err error) int {
	line, _ := parserErrLineCol(err)
	return line
}

func wrapJSLibSource(code string) string {
	return "(function(module,exports){" + code + "\n;return module.exports;})"
}

func (e *Engine) compileJS(src Source, entry, hash string) (*Compiled, error) {
	prog, err := compileJSProgram(src.Name, src.Code)
	if err != nil {
		return nil, err
	}
	jsLibs := filterLibrariesForLanguage(src.Libraries, LangJS)
	libProgs := make(map[string]*goja.Program, len(jsLibs))
	for libName, libSrc := range jsLibs {
		lp, lErr := compileJSProgram(libName, wrapJSLibSource(libSrc.Code))
		if lErr != nil {
			return nil, lErr
		}
		libProgs[libName] = lp
	}

	maxVMs := e.poolOpts.MaxVMs
	if maxVMs <= 0 {
		maxVMs = 8
	}
	jc := &jsCompiled{
		prog:  prog,
		libs:  libProgs,
		entry: entry,
		sem:   make(chan struct{}, maxVMs),
	}
	comp := &Compiled{
		engine:  e,
		source:  src,
		hash:    hash,
		js:      jc,
		entry:   entry,
		maxUses: e.poolOpts.RecycleAfter,
	}

	if err := e.verifyJSEntryPoint(comp); err != nil {
		return nil, err
	}
	return comp, nil
}

func (e *Engine) verifyJSEntryPoint(comp *Compiled) (retErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			retErr = &Error{
				Kind:    ErrInternal,
				Script:  comp.source.Name,
				Message: fmt.Sprintf("internal panic: %v", rec),
			}
		}
	}()
	runCtx, cancel := context.WithTimeout(context.Background(), e.limits.Timeout)
	defer cancel()

	st := &runState{
		engine:       e,
		limits:       e.limits,
		flowMap:      map[string]any{},
		connectorMap: map[string]any{},
		metadata:     map[string]any{},
	}
	vm := e.newJSRuntime(comp, e.limits, st, false)
	stopWatch := watchJSTimeout(runCtx, vm)
	defer stopWatch()

	if _, err := vm.RunProgram(comp.js.prog); err != nil {
		return e.classifyJSErr(comp.source.Name, runCtx, err)
	}
	fnVal := vm.Get(comp.entry)
	if _, ok := goja.AssertFunction(fnVal); !ok {
		return &Error{
			Kind:    ErrDeploy,
			Script:  comp.source.Name,
			Message: fmt.Sprintf("missing entry-point function %q", comp.entry),
		}
	}
	return nil
}

func (e *Engine) acquireJSSlot(ctx context.Context, comp *Compiled) error {
	if comp.closed.Load() || comp.js.closed.Load() {
		return &Error{Kind: ErrInternal, Script: comp.source.Name, Message: "compiled JS script is closed"}
	}
	waitTimer := time.NewTimer(e.poolOpts.AcquireWait)
	defer waitTimer.Stop()

	select {
	case comp.js.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return &Error{Kind: ErrTimeout, Script: comp.source.Name, Message: "cancelled while waiting for JS VM slot", Cause: ctx.Err()}
	case <-waitTimer.C:
		return &Error{Kind: ErrBusy, Script: comp.source.Name, Message: "JS VM pool busy"}
	}
}

func (e *Engine) runJS(ctx context.Context, comp *Compiled, in Input) (Output, error) {
	if comp.js == nil {
		return Output{}, &Error{Kind: ErrInternal, Script: comp.source.Name, Message: "missing compiled JS program"}
	}
	lim := e.limits
	if in.Limits != nil {
		lim = (*in.Limits).withDefaults()
	}

	if err := e.acquireJSSlot(ctx, comp); err != nil {
		return Output{}, err
	}
	defer func() { <-comp.js.sem }()

	runCtx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()

	st := &runState{
		engine:       e,
		limits:       lim,
		input:        in,
		flowMap:      cloneAnyMap(in.FlowMap),
		connectorMap: cloneAnyMap(in.ConnectorMap),
		metadata:     make(map[string]any),
	}

	vm := e.newJSRuntime(comp, lim, st, false)
	if in.PanicHook != nil {
		_ = vm.Set("_test_panic", func(goja.FunctionCall) goja.Value {
			in.PanicHook()
			return goja.Undefined()
		})
	}

	stopWatch := watchJSTimeout(runCtx, vm)
	defer stopWatch()

	var (
		out    Output
		runErr error
	)

	func() {
		defer func() {
			if rec := recover(); rec != nil {
				runErr = &Error{
					Kind:    ErrInternal,
					Script:  comp.source.Name,
					Message: fmt.Sprintf("internal panic: %v", rec),
				}
			}
		}()

		if _, err := vm.RunProgram(comp.js.prog); err != nil {
			runErr = e.classifyJSErr(comp.source.Name, runCtx, err)
			return
		}

		entryFn, ok := goja.AssertFunction(vm.Get(comp.entry))
		if !ok {
			runErr = &Error{
				Kind:    ErrRuntime,
				Script:  comp.source.Name,
				Message: fmt.Sprintf("entry function %q not defined", comp.entry),
			}
			return
		}

		doc := normalizeDocInput(in.Document)
		ctxObj := newJSCtxObject(vm, st, lim)
		docObj := newJSDocObject(vm, st, lim, doc, "", "")
		if comp.source.Kind == KindResponseTransformer {
			docObj = newJSDocObject(vm, st, lim, doc, in.RespStatus, in.RespText)
		}

		var args []goja.Value
		switch comp.source.Kind {
		case KindFilter, KindTransformer, KindResponseTransformer:
			args = []goja.Value{docObj, ctxObj}
		case KindPreprocessor:
			args = []goja.Value{vm.ToValue(in.RawString), ctxObj}
		case KindPostprocessor, KindDeploy, KindUndeploy:
			args = []goja.Value{ctxObj}
		case KindAckBuilder:
			args = []goja.Value{docObj, ctxObj, vm.ToValue(in.AckCode), vm.ToValue(in.AckText)}
		}

		ret, err := entryFn(goja.Undefined(), args...)
		if err != nil {
			runErr = e.classifyJSErr(comp.source.Name, runCtx, err)
			return
		}

		out, runErr = e.handleJSEntryReturn(vm, st, comp.source, doc, ret)
		if runErr != nil {
			return
		}
		out.Metadata = st.metadata
		out.FlowMap = st.flowMap
		out.ConnectorMap = st.connectorMap
		out.Logs = st.logs
	}()

	return out, runErr
}

func watchJSTimeout(ctx context.Context, vm *goja.Runtime) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt(ctx.Err())
		case <-done:
		}
	}()
	return func() {
		close(done)
		vm.ClearInterrupt()
	}
}

func jsThrow(vm *goja.Runtime, format string, args ...any) {
	panic(vm.NewGoError(fmt.Errorf(format, args...)))
}

func (e *Engine) newJSRuntime(comp *Compiled, lim Limits, st *runState, allowEvalForDebug bool) *goja.Runtime {
	vm := goja.New()
	vm.SetMaxCallStackSize(lim.CallStackSize)
	vm.SetTimeSource(e.clock.Now)
	vm.SetRandSource(func() float64 {
		var buf [8]byte
		_, _ = rand.Read(buf[:])
		v := binary.LittleEndian.Uint64(buf[:]) >> 11
		return float64(v) / float64(uint64(1)<<53)
	})

	if !allowEvalForDebug {
		// Block indirect Function/GeneratorFunction/AsyncFunction/AsyncGeneratorFunction constructor chains and eval in production JS sandboxes.
		for _, snippet := range []string{
			`(function(){try{Object.defineProperty(Function.prototype,'constructor',{value:function(){throw new Error('Function constructor is disabled in sandbox');},writable:false,configurable:false});}catch(e){}})()`,
			`(function(){try{Object.defineProperty(Object.getPrototypeOf(function*(){}),'constructor',{value:function(){throw new Error('GeneratorFunction constructor is disabled in sandbox');},writable:false,configurable:false});}catch(e){}})()`,
			`(function(){try{Object.defineProperty(Object.getPrototypeOf(async function(){}),'constructor',{value:function(){throw new Error('AsyncFunction constructor is disabled in sandbox');},writable:false,configurable:false});}catch(e){}})()`,
			`(function(){try{Object.defineProperty(Object.getPrototypeOf(async function*(){}),'constructor',{value:function(){throw new Error('AsyncGeneratorFunction constructor is disabled in sandbox');},writable:false,configurable:false});}catch(e){}})()`,
		} {
			_, _ = vm.RunString(snippet)
		}
		_ = vm.Set("eval", func(goja.FunctionCall) goja.Value {
			jsThrow(vm, "eval is disabled in sandbox")
			return goja.Undefined()
		})
	}
	_ = vm.Set("Function", func(goja.FunctionCall) goja.Value {
		jsThrow(vm, "Function constructor is disabled in sandbox")
		return goja.Undefined()
	})

	// Suppress stdout/process globals
	_ = vm.Set("require", e.makeJSRequire(vm, comp))
	e.installJSModules(vm, lim)
	if e.opts.ExtraJSInstaller != nil {
		e.opts.ExtraJSInstaller(func(name string, val any) {
			_ = vm.Set(name, toJSValue(vm, val))
		})
	}
	return vm
}

func toJSValue(vm *goja.Runtime, v any) goja.Value {
	switch x := v.(type) {
	case nil:
		return goja.Null()
	case JSFunc:
		fn := x
		return vm.ToValue(func(call goja.FunctionCall) goja.Value {
			goArgs := make([]any, len(call.Arguments))
			for i, arg := range call.Arguments {
				if arg == nil || goja.IsUndefined(arg) || goja.IsNull(arg) {
					goArgs[i] = nil
				} else {
					goArgs[i] = arg.Export()
				}
			}
			res, err := fn(goArgs...)
			if err != nil {
				jsThrow(vm, "%v", err)
			}
			return toJSValue(vm, res)
		})
	case map[string]any:
		obj := vm.NewObject()
		for k, val := range x {
			_ = obj.Set(k, toJSValue(vm, val))
		}
		return obj
	case map[string]string:
		obj := vm.NewObject()
		for k, val := range x {
			_ = obj.Set(k, vm.ToValue(val))
		}
		return obj
	case []any:
		items := make([]any, len(x))
		for i, item := range x {
			items[i] = toJSValue(vm, item)
		}
		return vm.NewArray(items...)
	default:
		return vm.ToValue(v)
	}
}

func (e *Engine) makeJSRequire(vm *goja.Runtime, comp *Compiled) func(goja.FunctionCall) goja.Value {
	loaded := make(map[string]goja.Value)
	return func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) < 1 {
			jsThrow(vm, "require expects module name")
		}
		reqName := call.Argument(0).String()
		name := strings.TrimPrefix(reqName, "lib.")
		if v, ok := loaded[name]; ok {
			return v
		}
		if comp == nil || comp.js == nil {
			jsThrow(vm, "library %q not found", reqName)
		}
		prog, ok := comp.js.libs[name]
		if !ok {
			prog, ok = comp.js.libs[reqName]
		}
		if !ok {
			jsThrow(vm, "library %q not found", reqName)
		}
		val, err := vm.RunProgram(prog)
		if err != nil {
			panic(err)
		}
		fn, ok := goja.AssertFunction(val)
		if !ok {
			jsThrow(vm, "library %q failed wrapper initialization", reqName)
		}
		modObj := vm.NewObject()
		exportsObj := vm.NewObject()
		_ = modObj.Set("exports", exportsObj)
		res, err := fn(goja.Undefined(), modObj, exportsObj)
		if err != nil {
			panic(err)
		}
		loaded[name] = res
		return res
	}
}

func (e *Engine) classifyJSErr(scriptName string, ctx context.Context, err error) *Error {
	if err == nil {
		return nil
	}
	var ie *goja.InterruptedError
	if errors.As(err, &ie) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		msg := "script execution timed out"
		if ie != nil && ie.Value() != nil {
			s := fmt.Sprint(ie.Value())
			if strings.Contains(s, dbgPausedErrToken) {
				msg = "debug session stopped"
			}
		}
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: msg, Cause: err}
	}
	if ctx != nil && ctx.Err() != nil {
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: "script execution timed out", Cause: err}
	}
	var ex *goja.Exception
	if errors.As(err, &ex) {
		line := 0
		var traceParts []string
		for _, f := range ex.Stack() {
			pos := f.Position()
			if line == 0 && pos.Line > 0 {
				line = pos.Line
			}
			traceParts = append(traceParts, fmt.Sprintf("%s (%s:%d)", f.FuncName(), f.SrcName(), pos.Line))
		}
		msg := ex.String()
		kind := ErrRuntime
		if strings.Contains(strings.ToLower(msg), "limit exceeded") {
			kind = ErrLimit
		}
		return &Error{
			Kind:    kind,
			Script:  scriptName,
			Line:    line,
			Message: msg,
			Trace:   strings.Join(traceParts, "\n"),
			Cause:   err,
		}
	}
	var se *Error
	if errors.As(err, &se) {
		return se
	}
	return &Error{Kind: ErrRuntime, Script: scriptName, Message: err.Error(), Cause: err}
}

func (e *Engine) handleJSEntryReturn(vm *goja.Runtime, st *runState, src Source, doc datatype.Document, ret goja.Value) (Output, error) {
	var out Output
	lim := st.limits
	outbound := datatype.NormalizeType(st.input.OutboundType)
	inbound := datatype.NormalizeType(st.input.InboundType)

	switch src.Kind {
	case KindFilter:
		if ret == nil || goja.IsUndefined(ret) || goja.IsNull(ret) {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "filter must return true or false"}
		}
		exported := ret.Export()
		b, ok := exported.(bool)
		if !ok {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "filter must return true or false"}
		}
		out.Accepted = b
		return out, nil

	case KindTransformer:
		var outDoc datatype.Document
		if ret == nil || goja.IsUndefined(ret) || goja.IsNull(ret) {
			if outbound != "" && inbound != "" && outbound != inbound {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: fmt.Sprintf("transformer must return an %s value", outbound)}
			}
			outDoc = doc
		} else if d, ok := unwrapJSDoc(ret); ok {
			outDoc = d
		} else {
			exported := ret.Export()
			switch v := exported.(type) {
			case string:
				if len(v) > lim.MaxOutputBytes {
					return Output{}, &Error{Kind: ErrLimit, Script: src.Name, Message: "output exceeds max_message_size"}
				}
				parsed, err := parseOutboundString(outbound, v, lim)
				if err != nil {
					return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
				}
				outDoc = parsed
			case map[string]any, []any:
				if outbound != datatype.TypeJSON {
					return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "object/array return is only allowed when outbound_type = json"}
				}
				encoded, err := stdjson.Marshal(v)
				if err != nil {
					return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
				}
				parsed, err := jdoc.Parse(encoded, datatype.ParseOptions{MaxDepth: lim.MaxJSONDepth, MaxSize: lim.MaxJSONBytes})
				if err != nil {
					return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
				}
				outDoc = parsed
			default:
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: fmt.Sprintf("unsupported return type %T from transformer", exported)}
			}
		}
		if outDoc != nil {
			raw, err := outDoc.Serialize()
			if err != nil {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
			}
			if len(raw) > lim.MaxOutputBytes {
				return Output{}, &Error{Kind: ErrLimit, Script: src.Name, Message: "serialized output exceeds max_message_size"}
			}
			out.Document = outDoc
			out.RawOutput = raw
		}
		return out, nil

	case KindResponseTransformer:
		if ret == nil || goja.IsUndefined(ret) || goja.IsNull(ret) {
			return out, nil
		}
		s, ok := ret.Export().(string)
		if !ok {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "transform_response must return null/undefined or status string"}
		}
		status := strings.ToUpper(s)
		if status != "SENT" && status != "QUEUED" && status != "ERROR" {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: fmt.Sprintf("invalid response status %q", s)}
		}
		out.ResponseStatus = status
		return out, nil

	case KindPreprocessor:
		if ret == nil || goja.IsUndefined(ret) || goja.IsNull(ret) {
			return out, nil
		}
		s, ok := ret.Export().(string)
		if !ok {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "preprocess must return string or null"}
		}
		if len(s) > lim.MaxOutputBytes {
			return Output{}, &Error{Kind: ErrLimit, Script: src.Name, Message: "preprocess output exceeds max_message_size"}
		}
		out.RawString = s
		out.HasRawString = true
		return out, nil

	case KindAckBuilder:
		if ret == nil || goja.IsUndefined(ret) || goja.IsNull(ret) {
			return out, nil
		}
		s, ok := ret.Export().(string)
		if !ok {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "build_ack must return string or null"}
		}
		out.RawString = s
		out.HasRawString = true
		return out, nil

	default:
		_ = vm
		return out, nil
	}
}

type jsDocHolder struct {
	doc        datatype.Document
	respStatus string
	respText   string
}

func unwrapJSDoc(val goja.Value) (datatype.Document, bool) {
	if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
		return nil, false
	}
	obj, ok := val.(*goja.Object)
	if !ok {
		return nil, false
	}
	raw := obj.Get("__jc_doc")
	if raw == nil || goja.IsUndefined(raw) {
		return nil, false
	}
	if h, ok := raw.Export().(*jsDocHolder); ok && h != nil && h.doc != nil {
		return h.doc, true
	}
	return nil, false
}

func newJSDocObject(vm *goja.Runtime, st *runState, lim Limits, doc datatype.Document, respStatus, respText string) *goja.Object {
	if st == nil {
		st = &runState{limits: lim}
	}
	holder := &jsDocHolder{doc: doc, respStatus: respStatus, respText: respText}
	obj := vm.NewObject()
	_ = obj.Set("__jc_doc", holder)
	_ = obj.Set("status", respStatus)
	_ = obj.Set("text", respText)

	_ = obj.Set("type", func(goja.FunctionCall) goja.Value {
		return vm.ToValue(holder.doc.Type())
	})
	_ = obj.Set("get", func(call goja.FunctionCall) goja.Value {
		path := call.Argument(0).String()
		v, ok := holder.doc.Get(path)
		if !ok {
			return goja.Null()
		}
		return vm.ToValue(v)
	})
	_ = obj.Set("get_all", func(call goja.FunctionCall) goja.Value {
		path := call.Argument(0).String()
		vals := holder.doc.GetAll(path)
		if len(vals) > lim.MaxTableElements {
			jsThrow(vm, "limit exceeded: get_all exceeded %d elements", lim.MaxTableElements)
		}
		items := make([]any, len(vals))
		for i, v := range vals {
			items[i] = v
		}
		return vm.NewArray(items...)
	})
	_ = obj.Set("set", func(call goja.FunctionCall) goja.Value {
		path := call.Argument(0).String()
		valArg := call.Argument(1)
		if jd, ok := holder.doc.(*jdoc.Document); ok {
			if valArg != nil && !goja.IsUndefined(valArg) && !goja.IsNull(valArg) {
				if s, isStr := valArg.Export().(string); isStr {
					if err := jd.Set(path, s); err != nil {
						jsThrow(vm, "%v", err)
					}
					return goja.Undefined()
				}
				if err := jd.SetAny(path, valArg.Export()); err != nil {
					jsThrow(vm, "%v", err)
				}
				return goja.Undefined()
			}
		}
		valStr := ""
		if valArg != nil && !goja.IsUndefined(valArg) && !goja.IsNull(valArg) {
			valStr = valArg.String()
		}
		if err := holder.doc.Set(path, valStr); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("delete", func(call goja.FunctionCall) goja.Value {
		if err := holder.doc.Delete(call.Argument(0).String()); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("exists", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(holder.doc.Exists(call.Argument(0).String()))
	})
	_ = obj.Set("count", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(holder.doc.Count(call.Argument(0).String()))
	})
	_ = obj.Set("clone", func(goja.FunctionCall) goja.Value {
		return newJSDocObject(vm, st, lim, holder.doc.Clone(), holder.respStatus, holder.respText)
	})
	_ = obj.Set("to_string", func(goja.FunctionCall) goja.Value {
		b, err := holder.doc.Serialize()
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		if len(b) > lim.MaxStringBytes {
			jsThrow(vm, "limit exceeded: to_string > %d bytes", lim.MaxStringBytes)
		}
		return vm.ToValue(string(b))
	})
	_ = obj.Set("each", func(call goja.FunctionCall) goja.Value {
		path := call.Argument(0).String()
		var cb goja.Callable
		if len(call.Arguments) >= 2 {
			cb, _ = goja.AssertFunction(call.Argument(1))
		}
		var out []any
		count := 0
		for n := range holder.doc.Each(path) {
			count++
			if count > lim.MaxTableElements {
				jsThrow(vm, "limit exceeded: each exceeded %d nodes", lim.MaxTableElements)
			}
			node := n
			nodeObj := vm.NewObject()
			_ = nodeObj.Set("get", func(c goja.FunctionCall) goja.Value {
				rel := "."
				if len(c.Arguments) >= 1 && !goja.IsUndefined(c.Argument(0)) {
					rel = c.Argument(0).String()
				}
				v, ok := node.Get(rel)
				if !ok {
					return goja.Null()
				}
				return vm.ToValue(v)
			})
			_ = nodeObj.Set("path", func(goja.FunctionCall) goja.Value {
				return vm.ToValue(node.Path())
			})
			if cb != nil {
				if _, err := cb(goja.Undefined(), nodeObj); err != nil {
					panic(err)
				}
			} else {
				out = append(out, nodeObj)
			}
		}
		if cb != nil {
			return goja.Undefined()
		}
		return vm.NewArray(out...)
	})

	// HL7 extras
	_ = obj.Set("get_raw", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "get_raw only supported on hl7v2 documents")
		}
		v, exists := m.GetRaw(call.Argument(0).String())
		if !exists {
			return goja.Null()
		}
		return vm.ToValue(v)
	})
	_ = obj.Set("set_raw", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "set_raw only supported on hl7v2 documents")
		}
		if err := m.SetRaw(call.Argument(0).String(), call.Argument(1).String()); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("set_null", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "set_null only supported on hl7v2 documents")
		}
		if err := m.SetNull(call.Argument(0).String()); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("is_null", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "is_null only supported on hl7v2 documents")
		}
		return vm.ToValue(m.IsNull(call.Argument(0).String()))
	})
	_ = obj.Set("add_segment", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "add_segment only supported on hl7v2 documents")
		}
		after := ""
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Argument(1)) && !goja.IsNull(call.Argument(1)) {
			after = call.Argument(1).String()
		}
		if err := m.AddSegment(call.Argument(0).String(), after); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("remove_segment", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "remove_segment only supported on hl7v2 documents")
		}
		idx := 1
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Argument(1)) && !goja.IsNull(call.Argument(1)) {
			idx = int(call.Argument(1).ToInteger())
		}
		if err := m.RemoveSegment(call.Argument(0).String(), idx); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("ack", func(call goja.FunctionCall) goja.Value {
		m, ok := unwrapHL7(holder.doc)
		if !ok {
			jsThrow(vm, "ack only supported on hl7v2 documents")
		}
		codeStr := "AA"
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Argument(0)) && !goja.IsNull(call.Argument(0)) {
			codeStr = strings.ToUpper(call.Argument(0).String())
		}
		text := ""
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Argument(1)) && !goja.IsNull(call.Argument(1)) {
			text = call.Argument(1).String()
		}
		mode := hl7v2.AckOriginal
		if strings.HasPrefix(codeStr, "C") {
			mode = hl7v2.AckEnhanced
		}
		ackMsg, err := hl7v2.BuildACK(m, hl7v2.AckOptions{Mode: mode, Code: hl7v2.AckCode(codeStr), Text: text})
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, st, lim, ackMsg.AsDocument(), "", "")
	})

	// JSON extras
	toObjFn := func(goja.FunctionCall) goja.Value {
		jd, ok := holder.doc.(*jdoc.Document)
		if !ok {
			jsThrow(vm, "to_object only supported on json documents")
		}
		return vm.ToValue(jd.ToAny())
	}
	fromObjFn := func(call goja.FunctionCall) goja.Value {
		jd, ok := holder.doc.(*jdoc.Document)
		if !ok {
			jsThrow(vm, "from_object only supported on json documents")
		}
		if err := jd.FromAny(call.Argument(0).Export()); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	}
	_ = obj.Set("to_table", toObjFn)
	_ = obj.Set("to_object", toObjFn)
	_ = obj.Set("from_table", fromObjFn)
	_ = obj.Set("from_object", fromObjFn)

	// XML extras
	_ = obj.Set("set_attr", func(call goja.FunctionCall) goja.Value {
		xd, ok := holder.doc.(*xml.Document)
		if !ok {
			jsThrow(vm, "set_attr only supported on xml documents")
		}
		if err := xd.SetAttr(call.Argument(0).String(), call.Argument(1).String(), call.Argument(2).String()); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("append", func(call goja.FunctionCall) goja.Value {
		xd, ok := holder.doc.(*xml.Document)
		if !ok {
			jsThrow(vm, "append only supported on xml documents")
		}
		if err := xd.AppendXML(call.Argument(0).String(), []byte(call.Argument(1).String())); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})

	return obj
}

func newJSCtxObject(vm *goja.Runtime, st *runState, lim Limits) *goja.Object {
	in := st.input
	obj := vm.NewObject()
	_ = obj.Set("message_id", in.MessageID)
	_ = obj.Set("connector_id", in.ConnectorID)
	_ = obj.Set("flow_id", in.FlowID)
	_ = obj.Set("flow_name", in.FlowName)
	_ = obj.Set("connector_name", in.ConnectorName)
	recTime := in.ReceivedAt
	if recTime.IsZero() && st.engine != nil && st.engine.clock != nil {
		recTime = st.engine.clock.Now()
	}
	_ = obj.Set("received_at", recTime.UTC().Format(time.RFC3339Nano))

	_ = obj.Set("source_map", newJSLocalMapObject(vm, cloneAnyMap(in.SourceMap), true, lim))
	_ = obj.Set("flow_map", newJSLocalMapObject(vm, st.flowMap, false, lim))
	_ = obj.Set("connector_map", newJSLocalMapObject(vm, st.connectorMap, false, lim))
	respAny := make(map[string]any, len(in.ResponseMap))
	for k, v := range in.ResponseMap {
		respAny[k] = v
	}
	_ = obj.Set("response_map", newJSLocalMapObject(vm, respAny, true, lim))
	_ = obj.Set("config", newJSLocalMapObject(vm, cloneAnyMap(in.ConfigMap), true, lim))

	var gfm MapBackend = in.GlobalFlowBackend
	if gfm == nil {
		if in.GlobalFlowMap != nil {
			gfm = in.GlobalFlowMap
		} else {
			gfm = NewSharedMap(lim.MaxGlobalFlowBytes, lim.MaxMapValueBytes)
		}
	}
	_ = obj.Set("global_flow_map", newJSSharedMapObject(vm, gfm, lim))

	if in.DisableGlobalMap {
		_ = obj.Set("global_map", newJSDisabledMapObject(vm))
	} else {
		var gm MapBackend = in.GlobalBackend
		if gm == nil {
			if in.GlobalMap != nil {
				gm = in.GlobalMap
			} else {
				gm = NewSharedMap(lim.MaxGlobalBytes, lim.MaxMapValueBytes)
			}
		}
		_ = obj.Set("global_map", newJSSharedMapObject(vm, gm, lim))
	}

	_ = obj.Set("metadata", newJSMetadataObject(vm, st, lim))
	_ = obj.Set("log", newJSLogObject(vm, st, lim))
	return obj
}

func newJSLocalMapObject(vm *goja.Runtime, m map[string]any, readOnly bool, lim Limits) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("get", func(call goja.FunctionCall) goja.Value {
		key := call.Argument(0).String()
		val, ok := m[key]
		if !ok {
			if len(call.Arguments) >= 2 {
				return call.Argument(1)
			}
			return goja.Null()
		}
		return vm.ToValue(normalizeJSGoVal(val))
	})
	_ = obj.Set("has", func(call goja.FunctionCall) goja.Value {
		_, ok := m[call.Argument(0).String()]
		return vm.ToValue(ok)
	})
	_ = obj.Set("keys", func(goja.FunctionCall) goja.Value {
		keys := make([]any, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].(string) < keys[j].(string) })
		return vm.NewArray(keys...)
	})
	_ = obj.Set("set", func(call goja.FunctionCall) goja.Value {
		if readOnly {
			jsThrow(vm, "map is read-only")
		}
		key := call.Argument(0).String()
		if len(key) > 256 {
			jsThrow(vm, "map key exceeds 256 bytes")
		}
		val := call.Argument(1)
		if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
			delete(m, key)
			return goja.Undefined()
		}
		gv := val.Export()
		b, err := stdjson.Marshal(gv)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		if len(b) > lim.MaxMapValueBytes {
			jsThrow(vm, "map value exceeds %d bytes", lim.MaxMapValueBytes)
		}
		m[key] = gv
		return goja.Undefined()
	})
	_ = obj.Set("delete", func(call goja.FunctionCall) goja.Value {
		if readOnly {
			jsThrow(vm, "map is read-only")
		}
		delete(m, call.Argument(0).String())
		return goja.Undefined()
	})
	return obj
}

func newJSSharedMapObject(vm *goja.Runtime, sm MapBackend, lim Limits) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("get", func(call goja.FunctionCall) goja.Value {
		val, ok := sm.Get(call.Argument(0).String())
		if !ok {
			if len(call.Arguments) >= 2 {
				return call.Argument(1)
			}
			return goja.Null()
		}
		return vm.ToValue(normalizeJSGoVal(val))
	})
	_ = obj.Set("set", func(call goja.FunctionCall) goja.Value {
		key := call.Argument(0).String()
		val := call.Argument(1)
		if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
			sm.Delete(key)
			return goja.Undefined()
		}
		gv := val.Export()
		b, err := stdjson.Marshal(gv)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		if len(b) > lim.MaxMapValueBytes {
			jsThrow(vm, "map value exceeds %d bytes", lim.MaxMapValueBytes)
		}
		if err := sm.Set(key, gv); err != nil {
			jsThrow(vm, "%v", err)
		}
		return goja.Undefined()
	})
	_ = obj.Set("delete", func(call goja.FunctionCall) goja.Value {
		sm.Delete(call.Argument(0).String())
		return goja.Undefined()
	})
	_ = obj.Set("has", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(sm.Has(call.Argument(0).String()))
	})
	_ = obj.Set("keys", func(goja.FunctionCall) goja.Value {
		keys := sm.Keys()
		items := make([]any, len(keys))
		for i, k := range keys {
			items[i] = k
		}
		return vm.NewArray(items...)
	})
	return obj
}

func normalizeJSGoVal(val any) any {
	switch v := val.(type) {
	case stdjson.Number:
		if i, err := v.Int64(); err == nil && i >= -maxSafeJSInt && i <= maxSafeJSInt {
			return i
		}
		if f, err := v.Float64(); err == nil {
			return f
		}
		return v.String()
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = normalizeJSGoVal(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalizeJSGoVal(item)
		}
		return out
	default:
		return val
	}
}

func newJSDisabledMapObject(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	deny := func(goja.FunctionCall) goja.Value {
		jsThrow(vm, "global_map is disabled (engine.allow_global_map = false); use ctx.global_flow_map instead")
		return goja.Undefined()
	}
	for _, m := range []string{"get", "set", "delete", "has", "keys"} {
		_ = obj.Set(m, deny)
	}
	return obj
}

func newJSMetadataObject(vm *goja.Runtime, st *runState, lim Limits) *goja.Object {
	obj := vm.NewObject()
	_ = obj.Set("get", func(call goja.FunctionCall) goja.Value {
		v, ok := st.metadata[call.Argument(0).String()]
		if !ok || v == nil {
			return goja.Null()
		}
		return vm.ToValue(v)
	})
	_ = obj.Set("set", func(call goja.FunctionCall) goja.Value {
		name := call.Argument(0).String()
		if st.metaSetCount >= lim.MaxMetadataSets {
			jsThrow(vm, "limit exceeded: metadata sets > %d", lim.MaxMetadataSets)
		}
		colType, ok := st.input.MetadataSchema[name]
		if !ok {
			jsThrow(vm, "unknown metadata column '%s'", name)
		}
		val := call.Argument(1)
		var exported any
		if val != nil && !goja.IsUndefined(val) && !goja.IsNull(val) {
			exported = val.Export()
		}
		coerced, err := coerceMetadataGoValue(colType, exported)
		if err != nil {
			jsThrow(vm, "metadata column '%s': %v", name, err)
		}
		st.metaSetCount++
		if coerced == nil {
			delete(st.metadata, name)
		} else {
			st.metadata[name] = coerced
		}
		return goja.Undefined()
	})
	return obj
}

func coerceMetadataGoValue(t MetadataType, val any) (any, error) {
	if val == nil {
		return nil, nil
	}
	switch t {
	case MetaString:
		var s string
		switch v := val.(type) {
		case string:
			s = v
		case int64:
			s = strconv.FormatInt(v, 10)
		case int:
			s = strconv.Itoa(v)
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && math.Trunc(v) == v && v >= -maxSafeJSInt && v <= maxSafeJSInt {
				s = strconv.FormatInt(int64(v), 10)
			} else {
				s = strconv.FormatFloat(v, 'g', 17, 64)
			}
		case bool:
			s = strconv.FormatBool(v)
		default:
			return nil, fmt.Errorf("expected string, number, or boolean (got %T)", val)
		}
		if len(s) > 4096 {
			return nil, errors.New("string metadata exceeds 4 KiB")
		}
		return s, nil
	case MetaInt:
		switch v := val.(type) {
		case int64:
			return v, nil
		case int:
			return int64(v), nil
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
				return nil, fmt.Errorf("non-integral number %v for Int column", v)
			}
			return int64(v), nil
		case string:
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid integer %q", v)
			}
			return n, nil
		default:
			return nil, fmt.Errorf("expected integer, got %T", val)
		}
	case MetaDouble:
		switch v := val.(type) {
		case int64:
			return float64(v), nil
		case int:
			return float64(v), nil
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, errors.New("NaN/Inf not allowed")
			}
			return v, nil
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("invalid float %q", v)
			}
			return f, nil
		default:
			return nil, fmt.Errorf("expected float, got %T", val)
		}
	case MetaBool:
		switch v := val.(type) {
		case bool:
			return v, nil
		case int64:
			if v == 0 {
				return false, nil
			}
			if v == 1 {
				return true, nil
			}
			return nil, fmt.Errorf("invalid numeric bool %d", v)
		case float64:
			if v == 0 {
				return false, nil
			}
			if v == 1 {
				return true, nil
			}
			return nil, fmt.Errorf("invalid numeric bool %v", v)
		case string:
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "true", "1":
				return true, nil
			case "false", "0":
				return false, nil
			default:
				return nil, fmt.Errorf("invalid bool string %q", v)
			}
		default:
			return nil, fmt.Errorf("expected bool, got %T", val)
		}
	case MetaTimestamp:
		switch v := val.(type) {
		case string:
			tm, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("invalid RFC3339 timestamp %q", v)
			}
			return tm.UTC().Format(time.RFC3339Nano), nil
		case time.Time:
			return v.UTC().Format(time.RFC3339Nano), nil
		case int64:
			return time.Unix(v, 0).UTC().Format(time.RFC3339Nano), nil
		case float64:
			return time.Unix(int64(v), 0).UTC().Format(time.RFC3339Nano), nil
		default:
			return nil, fmt.Errorf("expected timestamp string/date, got %T", val)
		}
	default:
		return nil, fmt.Errorf("unsupported column type %q", t)
	}
}

func newJSLogObject(vm *goja.Runtime, st *runState, lim Limits) *goja.Object {
	obj := vm.NewObject()
	nowFn := func() time.Time {
		if st.engine != nil && st.engine.clock != nil {
			return st.engine.clock.Now()
		}
		return time.Now()
	}
	for _, lvl := range []string{"debug", "info", "warn", "error"} {
		level := lvl
		_ = obj.Set(level, func(call goja.FunctionCall) goja.Value {
			if len(st.logs) >= lim.MaxLogLines {
				st.logDropped = true
				return goja.Undefined()
			}
			parts := make([]string, 0, len(call.Arguments))
			for _, a := range call.Arguments {
				parts = append(parts, a.String())
			}
			msg := strings.Join(parts, " ")
			if len(msg) > lim.MaxLogLineBytes {
				suffix := "...(truncated)"
				cut := lim.MaxLogLineBytes - len(suffix)
				if cut < 0 {
					cut = 0
				}
				msg = msg[:cut] + suffix
			}
			st.logs = append(st.logs, LogEntry{
				Level:   level,
				Message: msg,
				Time:    nowFn(),
			})
			return goja.Undefined()
		})
	}
	return obj
}

func (e *Engine) installJSModules(vm *goja.Runtime, lim Limits) {
	nowFn := e.clock.Now

	// json
	jsonMod := vm.NewObject()
	_ = jsonMod.Set("decode", func(call goja.FunctionCall) goja.Value {
		text := call.Argument(0).String()
		if len(text) > lim.MaxJSONBytes {
			jsThrow(vm, "limit exceeded: json.decode > %d bytes", lim.MaxJSONBytes)
		}
		dec := stdjson.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var raw any
		if err := dec.Decode(&raw); err != nil {
			jsThrow(vm, "invalid json: %v", err)
		}
		var out any
		var conv func(any, int) any
		conv = func(x any, depth int) any {
			if depth > lim.MaxJSONDepth {
				jsThrow(vm, "limit exceeded: json nesting depth > %d", lim.MaxJSONDepth)
			}
			switch v := x.(type) {
			case stdjson.Number:
				if i, err := v.Int64(); err == nil && i >= -maxSafeJSInt && i <= maxSafeJSInt {
					return i
				}
				if f, err := v.Float64(); err == nil {
					return f
				}
				return v.String()
			case map[string]any:
				res := make(map[string]any, len(v))
				for k, val := range v {
					res[k] = conv(val, depth+1)
				}
				return res
			case []any:
				res := make([]any, len(v))
				for i, val := range v {
					res[i] = conv(val, depth+1)
				}
				return res
			default:
				return v
			}
		}
		out = conv(raw, 0)
		return vm.ToValue(out)
	})
	_ = jsonMod.Set("encode", func(call goja.FunctionCall) goja.Value {
		val := call.Argument(0).Export()
		var b []byte
		var err error
		if len(call.Arguments) >= 2 && call.Argument(1).ToBoolean() {
			b, err = stdjson.MarshalIndent(val, "", "  ")
		} else {
			b, err = stdjson.Marshal(val)
		}
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		if len(b) > lim.MaxJSONBytes {
			jsThrow(vm, "limit exceeded: json.encode > %d bytes", lim.MaxJSONBytes)
		}
		return vm.ToValue(string(b))
	})
	_ = vm.Set("json", jsonMod)

	// xml
	xmlMod := vm.NewObject()
	_ = xmlMod.Set("parse", func(call goja.FunctionCall) goja.Value {
		doc, err := xml.Parse([]byte(call.Argument(0).String()), datatype.ParseOptions{MaxSize: lim.MaxOutputBytes, MaxDepth: lim.MaxJSONDepth})
		if err != nil {
			jsThrow(vm, "xml.parse: %v", err)
		}
		return newJSDocObject(vm, nil, lim, doc, "", "")
	})
	_ = xmlMod.Set("serialize", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected XML document")
		}
		xd, ok := d.(*xml.Document)
		if !ok {
			jsThrow(vm, "expected XML document")
		}
		indent := ""
		if len(call.Arguments) >= 2 {
			if m, ok := call.Argument(1).Export().(map[string]any); ok {
				if v, exists := m["indent"].(string); exists {
					indent = v
				}
			}
		}
		b, err := xd.SerializePretty(indent)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return vm.ToValue(string(b))
	})
	_ = xmlMod.Set("xpath", func(call goja.FunctionCall) goja.Value {
		var xd *xml.Document
		if d, ok := unwrapJSDoc(call.Argument(0)); ok {
			var isXML bool
			xd, isXML = d.(*xml.Document)
			if !isXML {
				jsThrow(vm, "expected XML document")
			}
		} else {
			var err error
			xd, err = xml.Parse([]byte(call.Argument(0).String()), datatype.ParseOptions{MaxSize: lim.MaxOutputBytes, MaxDepth: lim.MaxJSONDepth})
			if err != nil {
				jsThrow(vm, "xml.xpath: %v", err)
			}
		}
		expr := call.Argument(1).String()
		var nsMap map[string]string
		if len(call.Arguments) >= 3 {
			if rawNS, ok := call.Argument(2).Export().(map[string]any); ok {
				nsMap = make(map[string]string, len(rawNS))
				for k, v := range rawNS {
					nsMap[k] = fmt.Sprint(v)
				}
			}
		}
		vals, err := xd.Query(expr, nsMap)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		if len(vals) > lim.MaxTableElements {
			jsThrow(vm, "limit exceeded: xpath > %d elements", lim.MaxTableElements)
		}
		arr := make([]any, len(vals))
		for i, v := range vals {
			arr[i] = v
		}
		return vm.NewArray(arr...)
	})
	_ = xmlMod.Set("escape", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(xml.Escape(call.Argument(0).String()))
	})
	_ = xmlMod.Set("unescape", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(xml.Unescape(call.Argument(0).String()))
	})
	_ = vm.Set("xml", xmlMod)

	// hl7
	hl7Mod := vm.NewObject()
	wrapHL7TSObj := func(ts hl7v2.TS) *goja.Object {
		o := vm.NewObject()
		_ = o.Set("__jc_ts", ts)
		_ = o.Set("format", func(call goja.FunctionCall) goja.Value {
			return vm.ToValue(ts.Format(call.Argument(0).String()))
		})
		_ = o.Set("unix", func(goja.FunctionCall) goja.Value {
			return vm.ToValue(ts.Time.Unix())
		})
		_ = o.Set("precision", func(goja.FunctionCall) goja.Value {
			return vm.ToValue(int(ts.Precision))
		})
		_ = o.Set("toString", func(goja.FunctionCall) goja.Value {
			return vm.ToValue(ts.String())
		})
		return o
	}
	var makeTS func(hl7v2.TS) *goja.Object
	makeTS = func(ts hl7v2.TS) *goja.Object {
		o := wrapHL7TSObj(ts)
		_ = o.Set("add", func(call goja.FunctionCall) goja.Value {
			secs := call.Argument(0).ToFloat()
			nextTS := hl7v2.TS{
				Time:      ts.Time.Add(time.Duration(secs * float64(time.Second))),
				Precision: ts.Precision,
				HasZone:   ts.HasZone,
			}
			return makeTS(nextTS)
		})
		return o
	}

	_ = hl7Mod.Set("parse", func(call goja.FunctionCall) goja.Value {
		strict := false
		if len(call.Arguments) >= 2 {
			if m, ok := call.Argument(1).Export().(map[string]any); ok {
				strict, _ = m["strict"].(bool)
			}
		}
		msg, err := hl7v2.Parse([]byte(call.Argument(0).String()), hl7v2.ParseOptions{MaxSize: lim.MaxOutputBytes, Strict: strict})
		if err != nil {
			jsThrow(vm, "hl7.parse: %v", err)
		}
		return newJSDocObject(vm, nil, lim, msg.AsDocument(), "", "")
	})
	_ = hl7Mod.Set("new", func(call goja.FunctionCall) goja.Value {
		d := hl7v2.DefaultDelimiters()
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Argument(0)) && !goja.IsNull(call.Argument(0)) {
			ds := call.Argument(0).String()
			if len(ds) >= 5 {
				d = hl7v2.Delimiters{Field: ds[0], Component: ds[1], Repetition: ds[2], Escape: ds[3], Subcomponent: ds[4]}
			}
		}
		msg, err := hl7v2.New(d)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, msg.AsDocument(), "", "")
	})
	_ = hl7Mod.Set("escape", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(hl7v2.Escape(call.Argument(0).String(), hl7v2.DefaultDelimiters()))
	})
	_ = hl7Mod.Set("unescape", func(call goja.FunctionCall) goja.Value {
		v, _ := hl7v2.Unescape(call.Argument(0).String(), hl7v2.DefaultDelimiters())
		return vm.ToValue(v)
	})
	_ = hl7Mod.Set("ack", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected hl7v2 document")
		}
		m, ok := unwrapHL7(d)
		if !ok {
			jsThrow(vm, "expected hl7v2 document")
		}
		code := strings.ToUpper(call.Argument(1).String())
		text := ""
		if len(call.Arguments) >= 3 && !goja.IsUndefined(call.Argument(2)) && !goja.IsNull(call.Argument(2)) {
			text = call.Argument(2).String()
		}
		mode := hl7v2.AckOriginal
		if strings.HasPrefix(code, "C") {
			mode = hl7v2.AckEnhanced
		}
		ackMsg, err := hl7v2.BuildACK(m, hl7v2.AckOptions{Mode: mode, Code: hl7v2.AckCode(code), Text: text})
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, ackMsg.AsDocument(), "", "")
	})
	_ = hl7Mod.Set("datetime", func(call goja.FunctionCall) goja.Value {
		loc := time.UTC
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Argument(1)) && !goja.IsNull(call.Argument(1)) {
			if parsedLoc, err := time.LoadLocation(call.Argument(1).String()); err == nil {
				loc = parsedLoc
			}
		}
		ts, err := hl7v2.ParseTS(call.Argument(0).String(), loc)
		if err != nil {
			jsThrow(vm, "hl7.datetime: %v", err)
		}
		return makeTS(ts)
	})
	_ = hl7Mod.Set("now", func(call goja.FunctionCall) goja.Value {
		now := nowFn().UTC()
		if len(call.Arguments) >= 1 && !goja.IsUndefined(call.Argument(0)) && !goja.IsNull(call.Argument(0)) {
			if parsedLoc, err := time.LoadLocation(call.Argument(0).String()); err == nil {
				now = now.In(parsedLoc)
			}
		}
		return makeTS(hl7v2.TS{Time: now, Precision: hl7v2.PrecisionSecond})
	})
	_ = hl7Mod.Set("format", func(call goja.FunctionCall) goja.Value {
		var t time.Time
		arg0 := call.Argument(0)
		if obj, ok := arg0.(*goja.Object); ok {
			if tsVal := obj.Get("__jc_ts"); tsVal != nil && !goja.IsUndefined(tsVal) {
				if ts, ok := tsVal.Export().(hl7v2.TS); ok {
					t = ts.Time
				}
			} else if tmVal := obj.Get("__jc_time"); tmVal != nil && !goja.IsUndefined(tmVal) {
				if tm, ok := tmVal.Export().(time.Time); ok {
					t = tm
				}
			}
		}
		if t.IsZero() {
			t = time.Unix(arg0.ToInteger(), 0).UTC()
		}
		prec := hl7v2.PrecisionSecond
		if len(call.Arguments) >= 2 && !goja.IsUndefined(call.Argument(1)) {
			prec = hl7v2.Precision(call.Argument(1).ToInteger())
		}
		withZone := false
		if len(call.Arguments) >= 3 && !goja.IsUndefined(call.Argument(2)) {
			withZone = call.Argument(2).ToBoolean()
		}
		return vm.ToValue(hl7v2.FormatTS(t, prec, withZone))
	})
	_ = vm.Set("hl7", hl7Mod)

	// convert
	convMod := vm.NewObject()
	_ = convMod.Set("hl7_to_xml", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected hl7v2 document")
		}
		m, ok := unwrapHL7(d)
		if !ok {
			jsThrow(vm, "expected hl7v2 document")
		}
		xd, err := convert.HL7ToXML(m)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, xd, "", "")
	})
	_ = convMod.Set("xml_to_hl7", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected xml document")
		}
		xd, ok := d.(*xml.Document)
		if !ok {
			jsThrow(vm, "expected xml document")
		}
		m, err := convert.XMLToHL7(xd)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, m.AsDocument(), "", "")
	})
	_ = convMod.Set("hl7_to_json", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected hl7v2 document")
		}
		m, ok := unwrapHL7(d)
		if !ok {
			jsThrow(vm, "expected hl7v2 document")
		}
		jd, err := convert.HL7ToJSON(m)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, jd, "", "")
	})
	_ = convMod.Set("xml_to_json", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected xml document")
		}
		xd, ok := d.(*xml.Document)
		if !ok {
			jsThrow(vm, "expected xml document")
		}
		jd, err := convert.XMLToJSON(xd)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, jd, "", "")
	})
	_ = convMod.Set("json_to_xml", func(call goja.FunctionCall) goja.Value {
		d, ok := unwrapJSDoc(call.Argument(0))
		if !ok {
			jsThrow(vm, "expected json document")
		}
		jd, ok := d.(*jdoc.Document)
		if !ok {
			jsThrow(vm, "expected json document")
		}
		xd, err := convert.JSONToXML(jd)
		if err != nil {
			jsThrow(vm, "%v", err)
		}
		return newJSDocObject(vm, nil, lim, xd, "", "")
	})
	_ = vm.Set("convert", convMod)

	// time
	var makeTimeObj func(time.Time) *goja.Object
	makeTimeObj = func(tm time.Time) *goja.Object {
		o := vm.NewObject()
		_ = o.Set("__jc_time", tm)
		_ = o.Set("format", func(call goja.FunctionCall) goja.Value {
			return vm.ToValue(tm.Format(translateTimeLayout(call.Argument(0).String())))
		})
		_ = o.Set("unix", func(goja.FunctionCall) goja.Value {
			return vm.ToValue(tm.Unix())
		})
		_ = o.Set("unix_ms", func(goja.FunctionCall) goja.Value {
			return vm.ToValue(tm.UnixMilli())
		})
		_ = o.Set("add", func(call goja.FunctionCall) goja.Value {
			secs := call.Argument(0).ToFloat()
			return makeTimeObj(tm.Add(time.Duration(secs * float64(time.Second))))
		})
		_ = o.Set("date", func(goja.FunctionCall) goja.Value {
			return vm.ToValue(tm.Format("2006-01-02"))
		})
		return o
	}
	timeMod := vm.NewObject()
	_ = timeMod.Set("now", func(goja.FunctionCall) goja.Value {
		return makeTimeObj(nowFn())
	})
	_ = timeMod.Set("parse", func(call goja.FunctionCall) goja.Value {
		txt := call.Argument(0).String()
		layout := translateTimeLayout(call.Argument(1).String())
		loc := time.UTC
		if len(call.Arguments) >= 3 && !goja.IsUndefined(call.Argument(2)) && !goja.IsNull(call.Argument(2)) {
			if obj, ok := call.Argument(2).(*goja.Object); ok {
				if lv := obj.Get("__jc_loc"); lv != nil && !goja.IsUndefined(lv) && !goja.IsNull(lv) {
					if zl, ok := lv.Export().(*time.Location); ok && zl != nil {
						loc = zl
					}
				}
			} else if zl, err := time.LoadLocation(call.Argument(2).String()); err == nil {
				loc = zl
			}
		}
		tm, err := time.ParseInLocation(layout, txt, loc)
		if err != nil {
			jsThrow(vm, "time.parse: %v", err)
		}
		return makeTimeObj(tm)
	})
	_ = timeMod.Set("zone", func(call goja.FunctionCall) goja.Value {
		loc, err := time.LoadLocation(call.Argument(0).String())
		if err != nil {
			jsThrow(vm, "time.zone: %v", err)
		}
		o := vm.NewObject()
		_ = o.Set("__jc_loc", loc)
		_ = o.Set("name", loc.String())
		return o
	})
	_ = vm.Set("time", timeMod)

	// utf8
	utf8Mod := vm.NewObject()
	_ = utf8Mod.Set("len", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(utf8.RuneCountInString(call.Argument(0).String()))
	})
	_ = utf8Mod.Set("upper", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(strings.ToUpperSpecial(unicode.CaseRanges, call.Argument(0).String()))
	})
	_ = utf8Mod.Set("lower", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(strings.ToLowerSpecial(unicode.CaseRanges, call.Argument(0).String()))
	})
	_ = vm.Set("utf8", utf8Mod)

	// base64
	b64Mod := vm.NewObject()
	_ = b64Mod.Set("encode", func(call goja.FunctionCall) goja.Value {
		s := call.Argument(0).String()
		urlSafe := false
		pad := true
		if len(call.Arguments) >= 2 {
			if opts, ok := call.Argument(1).Export().(map[string]any); ok {
				urlSafe, _ = opts["url"].(bool)
				if p, has := opts["pad"].(bool); has {
					pad = p
				}
			}
		}
		enc := base64.StdEncoding
		if urlSafe {
			enc = base64.URLEncoding
		}
		if !pad {
			enc = enc.WithPadding(base64.NoPadding)
		}
		out := enc.EncodeToString([]byte(s))
		if len(out) > lim.MaxStringBytes {
			jsThrow(vm, "limit exceeded: base64.encode")
		}
		return vm.ToValue(out)
	})
	_ = b64Mod.Set("decode", func(call goja.FunctionCall) goja.Value {
		s := call.Argument(0).String()
		var out []byte
		var err error
		if strings.ContainsAny(s, "-_") {
			if strings.Contains(s, "=") {
				out, err = base64.URLEncoding.DecodeString(s)
			} else {
				out, err = base64.RawURLEncoding.DecodeString(s)
			}
		} else if strings.Contains(s, "=") || len(s)%4 == 0 {
			out, err = base64.StdEncoding.DecodeString(s)
		} else {
			out, err = base64.RawStdEncoding.DecodeString(s)
		}
		if err != nil {
			jsThrow(vm, "base64.decode: %v", err)
		}
		return vm.ToValue(string(out))
	})
	_ = vm.Set("base64", b64Mod)

	// hex
	hexMod := vm.NewObject()
	_ = hexMod.Set("encode", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(hex.EncodeToString([]byte(call.Argument(0).String())))
	})
	_ = hexMod.Set("decode", func(call goja.FunctionCall) goja.Value {
		out, err := hex.DecodeString(call.Argument(0).String())
		if err != nil {
			jsThrow(vm, "hex.decode: %v", err)
		}
		return vm.ToValue(string(out))
	})
	_ = vm.Set("hex", hexMod)

	// hash
	hashMod := vm.NewObject()
	_ = hashMod.Set("sha256", func(call goja.FunctionCall) goja.Value {
		sum := sha256.Sum256([]byte(call.Argument(0).String()))
		return vm.ToValue(hex.EncodeToString(sum[:]))
	})
	_ = hashMod.Set("sha256_raw", func(call goja.FunctionCall) goja.Value {
		sum := sha256.Sum256([]byte(call.Argument(0).String()))
		return vm.ToValue(string(sum[:]))
	})
	_ = hashMod.Set("sha1", func(call goja.FunctionCall) goja.Value {
		sum := sha1.Sum([]byte(call.Argument(0).String())) // #nosec G401 -- script-exposed hash.sha1 compatibility helper
		return vm.ToValue(hex.EncodeToString(sum[:]))
	})
	_ = hashMod.Set("md5", func(call goja.FunctionCall) goja.Value {
		sum := md5.Sum([]byte(call.Argument(0).String())) // #nosec G401 -- script-exposed hash.md5 compatibility helper
		return vm.ToValue(hex.EncodeToString(sum[:]))
	})
	_ = hashMod.Set("hmac_sha256", func(call goja.FunctionCall) goja.Value {
		mac := hmac.New(sha256.New, []byte(call.Argument(0).String()))
		mac.Write([]byte(call.Argument(1).String()))
		return vm.ToValue(hex.EncodeToString(mac.Sum(nil)))
	})
	_ = vm.Set("hash", hashMod)

	// uuid
	uuidMod := vm.NewObject()
	_ = uuidMod.Set("v4", func(goja.FunctionCall) goja.Value {
		var b [16]byte
		_, _ = rand.Read(b[:])
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return vm.ToValue(formatUUID(b))
	})
	_ = uuidMod.Set("v7", func(goja.FunctionCall) goja.Value {
		var b [16]byte
		_, _ = rand.Read(b[:])
		ms := uint64(max(0, nowFn().UnixMilli()))
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], ms)
		copy(b[0:6], ts[2:8])
		b[6] = (b[6] & 0x0f) | 0x70
		b[8] = (b[8] & 0x3f) | 0x80
		return vm.ToValue(formatUUID(b))
	})
	_ = vm.Set("uuid", uuidMod)

	// regexp
	reCache := newRegexpCache(256)
	compileRe := func(pat, subj string) *regexp.Regexp {
		if len(subj) > lim.MaxRegexpSubject {
			jsThrow(vm, "limit exceeded: regexp subject > %d bytes", lim.MaxRegexpSubject)
		}
		re, err := reCache.get(pat)
		if err != nil {
			jsThrow(vm, "invalid regexp: %v", err)
		}
		return re
	}
	reMod := vm.NewObject()
	_ = reMod.Set("match", func(call goja.FunctionCall) goja.Value {
		subj := call.Argument(1).String()
		re := compileRe(call.Argument(0).String(), subj)
		m := re.FindStringSubmatch(subj)
		if m == nil {
			return goja.Null()
		}
		res := vm.NewObject()
		names := re.SubexpNames()
		for i, val := range m {
			_ = res.Set(strconv.Itoa(i), val)
			if i > 0 && names[i] != "" {
				_ = res.Set(names[i], val)
			}
		}
		return res
	})
	_ = reMod.Set("find_all", func(call goja.FunctionCall) goja.Value {
		subj := call.Argument(1).String()
		re := compileRe(call.Argument(0).String(), subj)
		limit := -1
		if len(call.Arguments) >= 3 && !goja.IsUndefined(call.Argument(2)) {
			limit = int(call.Argument(2).ToInteger())
		}
		matches := re.FindAllString(subj, limit)
		if len(matches) > lim.MaxTableElements {
			jsThrow(vm, "limit exceeded: regexp.find_all")
		}
		arr := make([]any, len(matches))
		for i, v := range matches {
			arr[i] = v
		}
		return vm.NewArray(arr...)
	})
	_ = reMod.Set("gsub", func(call goja.FunctionCall) goja.Value {
		subj := call.Argument(1).String()
		re := compileRe(call.Argument(0).String(), subj)
		replArg := call.Argument(2)
		replFn, _ := goja.AssertFunction(replArg)
		maxRepl := -1
		if len(call.Arguments) >= 4 && !goja.IsUndefined(call.Argument(3)) {
			maxRepl = int(call.Argument(3).ToInteger())
		}
		count := 0
		out := re.ReplaceAllStringFunc(subj, func(m string) string {
			if maxRepl >= 0 && count >= maxRepl {
				return m
			}
			count++
			if replFn != nil {
				res, err := replFn(goja.Undefined(), vm.ToValue(m))
				if err != nil {
					panic(err)
				}
				return res.String()
			}
			idx := re.FindStringSubmatchIndex(m)
			if idx == nil {
				return m
			}
			return string(re.ExpandString(nil, replArg.String(), m, idx))
		})
		if len(out) > lim.MaxStringBytes {
			jsThrow(vm, "limit exceeded: regexp.gsub > %d bytes", lim.MaxStringBytes)
		}
		return vm.ToValue(out)
	})
	_ = reMod.Set("test", func(call goja.FunctionCall) goja.Value {
		subj := call.Argument(1).String()
		re := compileRe(call.Argument(0).String(), subj)
		return vm.ToValue(re.MatchString(subj))
	})
	_ = reMod.Set("escape", func(call goja.FunctionCall) goja.Value {
		return vm.ToValue(regexp.QuoteMeta(call.Argument(0).String()))
	})
	_ = vm.Set("regexp", reMod)

	// lookup
	lookupMod := vm.NewObject()
	_ = lookupMod.Set("get", func(call goja.FunctionCall) goja.Value {
		tblName := call.Argument(0).String()
		key := call.Argument(1).String()
		tbl, ok := e.lookups.getTable(tblName)
		if !ok {
			jsThrow(vm, "unknown lookup table '%s'", tblName)
		}
		if v, exists := tbl[key]; exists {
			return vm.ToValue(v)
		}
		if len(call.Arguments) >= 3 {
			return call.Argument(2)
		}
		return goja.Null()
	})
	_ = lookupMod.Set("has", func(call goja.FunctionCall) goja.Value {
		tblName := call.Argument(0).String()
		key := call.Argument(1).String()
		tbl, ok := e.lookups.getTable(tblName)
		if !ok {
			jsThrow(vm, "unknown lookup table '%s'", tblName)
		}
		_, exists := tbl[key]
		return vm.ToValue(exists)
	})
	_ = lookupMod.Set("reverse", func(call goja.FunctionCall) goja.Value {
		tblName := call.Argument(0).String()
		val := call.Argument(1).String()
		tbl, ok := e.lookups.getTable(tblName)
		if !ok {
			jsThrow(vm, "unknown lookup table '%s'", tblName)
		}
		for k, v := range tbl {
			if v == val {
				return vm.ToValue(k)
			}
		}
		if len(call.Arguments) >= 3 {
			return call.Argument(2)
		}
		return goja.Null()
	})
	_ = vm.Set("lookup", lookupMod)

	// template
	tmplMod := vm.NewObject()
	_ = tmplMod.Set("render", func(call goja.FunctionCall) goja.Value {
		tmpl := call.Argument(0).String()
		vars, _ := call.Argument(1).Export().(map[string]any)
		out := renderJSTemplate(tmpl, vars)
		if len(out) > lim.MaxStringBytes {
			jsThrow(vm, "limit exceeded: template.render")
		}
		return vm.ToValue(out)
	})
	_ = vm.Set("template", tmplMod)
}

func renderJSTemplate(tmpl string, vars map[string]any) string {
	var b strings.Builder
	b.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		idx := strings.Index(tmpl[i:], "${")
		if idx == -1 {
			b.WriteString(tmpl[i:])
			break
		}
		b.WriteString(tmpl[i : i+idx])
		start := i + idx + 2
		endRel := strings.IndexByte(tmpl[start:], '}')
		if endRel == -1 {
			b.WriteString(tmpl[i+idx:])
			break
		}
		expr := tmpl[start : start+endRel]
		key := expr
		defVal := ""
		if pipe := strings.IndexByte(expr, '|'); pipe >= 0 {
			key = expr[:pipe]
			defVal = expr[pipe+1:]
		}
		if val, ok := lookupNestedGoVar(vars, strings.TrimSpace(key)); ok && val != "" {
			b.WriteString(val)
		} else {
			b.WriteString(defVal)
		}
		i = start + endRel + 1
	}
	return b.String()
}

func lookupNestedGoVar(m map[string]any, path string) (string, bool) {
	if m == nil || path == "" {
		return "", false
	}
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = cm[p]
		if !ok || cur == nil {
			return "", false
		}
	}
	return fmt.Sprint(cur), true
}

// --- Static AST Linter for JS (L001, L003, L004, L005) ---

var jsForbiddenGlobals = map[string]bool{
	"eval":       true,
	"Function":   true,
	"process":    true,
	"Deno":       true,
	"Bun":        true,
	"globalThis": true,
}

func lintJS(kind Kind, code string, declaredColumns MetadataSchema) []LintFinding {
	prog, err := parser.ParseFile(nil, "lint.js", code, 0)
	if err != nil {
		line, col := parserErrLineCol(err)
		if line <= 0 {
			line, col = 1, 1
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
	var findings []LintFinding
	foundEntry := false

	lineAt := func(idx int) (int, int) {
		if idx < 1 || prog.File == nil {
			return 1, 1
		}
		pos := prog.File.Position(idx - 1)
		if pos.Line <= 0 {
			return 1, 1
		}
		return pos.Line, pos.Column
	}

	if prog != nil {
		for _, decl := range prog.DeclarationList {
			_ = decl
		}
		for _, st := range prog.Body {
			if fd, ok := st.(*ast.FunctionDeclaration); ok && fd.Function != nil && fd.Function.Name != nil {
				name := string(fd.Function.Name.Name)
				if name == expectedEntry {
					foundEntry = true
					if expectedParams >= 0 && fd.Function.ParameterList != nil && len(fd.Function.ParameterList.List) != expectedParams {
						ln, col := lineAt(int(fd.Idx0()))
						findings = append(findings, LintFinding{
							Code:     "L003",
							Severity: SeverityWarning,
							Line:     ln,
							Col:      col,
							Message:  fmt.Sprintf("entry function %q expects %d parameters, got %d", name, expectedParams, len(fd.Function.ParameterList.List)),
						})
					}
				}
			}
		}
	}

	// Scan identifiers & ctx.metadata.set("col", ...) calls lightly via source/AST
	if expectedEntry != "" && !foundEntry {
		findings = append(findings, LintFinding{
			Code:     "L003",
			Severity: SeverityWarning,
			Line:     1,
			Col:      1,
			Message:  fmt.Sprintf("entry-point function %q is missing", expectedEntry),
		})
	}

	walkJSLint(prog.Body, lineAt, declaredColumns, &findings)
	return findings
}

func walkJSLint(stmts []ast.Statement, lineAt func(int) (int, int), declaredColumns MetadataSchema, findings *[]LintFinding) {
	var visitExpr func(ast.Expression)
	var visitStmt func(ast.Statement)

	visitExpr = func(ex ast.Expression) {
		if ex == nil {
			return
		}
		switch v := ex.(type) {
		case *ast.Identifier:
			name := string(v.Name)
			if jsForbiddenGlobals[name] {
				ln, col := lineAt(int(v.Idx0()))
				*findings = append(*findings, LintFinding{
					Code:     "L004",
					Severity: SeverityError,
					Line:     ln,
					Col:      col,
					Message:  fmt.Sprintf("forbidden sandbox identifier %q", name),
				})
			}
		case *ast.CallExpression:
			// Check ctx.metadata.set("col", ...)
			if dot, ok := v.Callee.(*ast.DotExpression); ok && string(dot.Identifier.Name) == "set" {
				if innerDot, ok := dot.Left.(*ast.DotExpression); ok && string(innerDot.Identifier.Name) == "metadata" {
					if id, ok := innerDot.Left.(*ast.Identifier); ok && string(id.Name) == "ctx" && len(v.ArgumentList) >= 1 {
						if sl, ok := v.ArgumentList[0].(*ast.StringLiteral); ok && len(declaredColumns) > 0 {
							colName := string(sl.Value)
							if _, exists := declaredColumns[colName]; !exists {
								ln, col := lineAt(int(sl.Idx0()))
								*findings = append(*findings, LintFinding{
									Code:     "L005",
									Severity: SeverityWarning,
									Line:     ln,
									Col:      col,
									Message:  fmt.Sprintf("undeclared metadata column %q", colName),
								})
							}
						}
					}
				}
			}
			visitExpr(v.Callee)
			for _, a := range v.ArgumentList {
				visitExpr(a)
			}
		case *ast.DotExpression:
			visitExpr(v.Left)
		case *ast.BracketExpression:
			visitExpr(v.Left)
			visitExpr(v.Member)
		case *ast.AssignExpression:
			visitExpr(v.Left)
			visitExpr(v.Right)
		case *ast.BinaryExpression:
			visitExpr(v.Left)
			visitExpr(v.Right)
		case *ast.UnaryExpression:
			visitExpr(v.Operand)
		case *ast.ConditionalExpression:
			visitExpr(v.Test)
			visitExpr(v.Consequent)
			visitExpr(v.Alternate)
		case *ast.NewExpression:
			visitExpr(v.Callee)
			for _, a := range v.ArgumentList {
				visitExpr(a)
			}
		case *ast.SequenceExpression:
			for _, e := range v.Sequence {
				visitExpr(e)
			}
		case *ast.ArrayLiteral:
			for _, e := range v.Value {
				visitExpr(e)
			}
		case *ast.ObjectLiteral:
			for _, p := range v.Value {
				if pk, ok := p.(*ast.PropertyKeyed); ok {
					visitExpr(pk.Value)
				}
			}
		case *ast.FunctionLiteral:
			if v.Body != nil {
				visitStmt(v.Body)
			}
		case *ast.ArrowFunctionLiteral:
			if v.Body != nil {
				if bs, ok := v.Body.(*ast.BlockStatement); ok {
					visitStmt(bs)
				} else if eb, ok := v.Body.(*ast.ExpressionBody); ok {
					visitExpr(eb.Expression)
				}
			}
		}
	}

	visitStmt = func(st ast.Statement) {
		if st == nil {
			return
		}
		switch s := st.(type) {
		case *ast.BlockStatement:
			for _, b := range s.List {
				visitStmt(b)
			}
		case *ast.ExpressionStatement:
			visitExpr(s.Expression)
		case *ast.ReturnStatement:
			visitExpr(s.Argument)
		case *ast.IfStatement:
			visitExpr(s.Test)
			visitStmt(s.Consequent)
			visitStmt(s.Alternate)
		case *ast.WhileStatement:
			visitExpr(s.Test)
			visitStmt(s.Body)
		case *ast.DoWhileStatement:
			visitStmt(s.Body)
			visitExpr(s.Test)
		case *ast.ForStatement:
			if s.Initializer != nil {
				if fi, ok := s.Initializer.(*ast.ForLoopInitializerExpression); ok {
					visitExpr(fi.Expression)
				} else if fv, ok := s.Initializer.(*ast.ForLoopInitializerVarDeclList); ok {
					for _, b := range fv.List {
						if b.Initializer != nil {
							visitExpr(b.Initializer)
						}
					}
				}
			}
			visitExpr(s.Test)
			visitExpr(s.Update)
			visitStmt(s.Body)
		case *ast.ForInStatement:
			visitExpr(s.Source)
			visitStmt(s.Body)
		case *ast.ForOfStatement:
			visitExpr(s.Source)
			visitStmt(s.Body)
		case *ast.SwitchStatement:
			visitExpr(s.Discriminant)
			for _, c := range s.Body {
				visitExpr(c.Test)
				for _, b := range c.Consequent {
					visitStmt(b)
				}
			}
		case *ast.TryStatement:
			visitStmt(s.Body)
			if s.Catch != nil {
				visitStmt(s.Catch.Body)
			}
			visitStmt(s.Finally)
		case *ast.ThrowStatement:
			visitExpr(s.Argument)
		case *ast.FunctionDeclaration:
			if s.Function != nil && s.Function.Body != nil {
				visitStmt(s.Function.Body)
			}
		case *ast.VariableStatement:
			for _, b := range s.List {
				if b.Initializer != nil {
					visitExpr(b.Initializer)
				}
			}
		case *ast.LexicalDeclaration:
			for _, b := range s.List {
				if b.Initializer != nil {
					visitExpr(b.Initializer)
				}
			}
		}
	}

	for _, st := range stmts {
		visitStmt(st)
	}
}

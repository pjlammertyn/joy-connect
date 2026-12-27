// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
	lua "github.com/yuin/gopher-lua"
)

const maxSafeJSInt = 1 << 53

type runState struct {
	engine       *Engine
	limits       Limits
	input        Input
	flowMap      map[string]any
	connectorMap map[string]any
	metadata     map[string]any
	metaSetCount int
	logs         []LogEntry
	logDropped   bool
}

// Run executes compiled in a pooled isolated Lua VM and returns Output.
func (e *Engine) Run(ctx context.Context, comp *Compiled, in Input) (Output, error) {
	if comp == nil {
		return Output{}, &Error{Kind: ErrInternal, Message: "nil compiled script"}
	}
	lim := e.limits
	if in.Limits != nil {
		lim = (*in.Limits).withDefaults()
	}
	if e.sandboxErr != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: comp.source.Name, Message: e.sandboxErr.Error(), Cause: e.sandboxErr}
	}
	if e.sandbox != nil {
		return e.sandbox.Run(ctx, comp, in)
	}
	if comp.js != nil {
		return e.runJS(ctx, comp, in)
	}

	vm, err := comp.acquire(ctx, lim)
	if err != nil {
		return Output{}, err
	}
	discardVM := false
	defer func() {
		comp.release(vm, discardVM)
	}()

	runCtx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()
	vm.L.SetContext(runCtx)

	if in.Cleanup == nil {
		in.Cleanup = &CleanupList{}
	}
	defer in.Cleanup.Run()

	st := &runState{
		engine:       e,
		limits:       lim,
		input:        in,
		flowMap:      cloneAnyMap(in.FlowMap),
		connectorMap: cloneAnyMap(in.ConnectorMap),
		metadata:     make(map[string]any),
	}

	var out Output
	var runErr error

	func() {
		defer func() {
			if rec := recover(); rec != nil {
				discardVM = true
				runErr = &Error{
					Kind:    ErrInternal,
					Script:  comp.source.Name,
					Message: fmt.Sprintf("internal panic: %v", rec),
				}
			}
		}()

		env := e.newInvocationEnv(vm, comp, lim, st)
		if in.PanicHook != nil {
			env.RawSetString("_test_panic", vm.L.NewFunction(func(_ *lua.LState) int {
				in.PanicHook()
				return 0
			}))
		}
		if e.opts.ExtraInvocationInstaller != nil {
			e.opts.ExtraInvocationInstaller(vm.L, env, in)
		}

		// Load top-level chunk into fresh invocation env
		topFn := vm.L.NewFunctionFromProto(comp.proto)
		vm.L.SetFEnv(topFn, env)
		if err := vm.L.CallByParam(lua.P{Fn: topFn, NRet: 0, Protect: true}); err != nil {
			classified := e.classifyLuaErr(comp.source.Name, err)
			if classified.Kind == ErrTimeout || classified.Kind == ErrInternal {
				discardVM = true
			}
			runErr = classified
			return
		}

		entryFnVal := env.RawGetString(comp.entry)
		entryFn, ok := entryFnVal.(*lua.LFunction)
		if !ok {
			runErr = &Error{
				Kind:    ErrRuntime,
				Script:  comp.source.Name,
				Message: fmt.Sprintf("entry function %q not defined", comp.entry),
			}
			return
		}

		doc := normalizeDocInput(in.Document)
		ctxUD := newCtxUserdata(vm.L, st)

		var args []lua.LValue
		switch comp.source.Kind {
		case KindFilter, KindTransformer:
			args = []lua.LValue{newDocUserdata(vm.L, st, doc, "", ""), ctxUD}
		case KindResponseTransformer:
			args = []lua.LValue{newDocUserdata(vm.L, st, doc, in.RespStatus, in.RespText), ctxUD}
		case KindPreprocessor:
			args = []lua.LValue{lua.LString(in.RawString), ctxUD}
		case KindPostprocessor, KindDeploy, KindUndeploy:
			args = []lua.LValue{ctxUD}
		case KindAckBuilder:
			args = []lua.LValue{newDocUserdata(vm.L, st, doc, "", ""), ctxUD, lua.LString(in.AckCode), lua.LString(in.AckText)}
		}

		if err := vm.L.CallByParam(lua.P{Fn: entryFn, NRet: 1, Protect: true}, args...); err != nil {
			classified := e.classifyLuaErr(comp.source.Name, err)
			if classified.Kind == ErrTimeout || classified.Kind == ErrInternal {
				discardVM = true
			}
			runErr = classified
			return
		}

		ret := vm.L.Get(-1)
		vm.L.Pop(1)

		out, runErr = e.handleEntryReturn(vm.L, st, comp.source, doc, ret)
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

func (e *Engine) handleEntryReturn(L *lua.LState, st *runState, src Source, doc datatype.Document, ret lua.LValue) (Output, error) {
	var out Output
	lim := st.limits
	outbound := datatype.NormalizeType(st.input.OutboundType)
	inbound := datatype.NormalizeType(st.input.InboundType)

	switch src.Kind {
	case KindFilter:
		if ret.Type() != lua.LTBool {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "filter must return true or false"}
		}
		out.Accepted = lua.LVAsBool(ret)
		return out, nil

	case KindTransformer:
		var outDoc datatype.Document
		switch v := ret.(type) {
		case *lua.LNilType:
			if outbound != "" && inbound != "" && outbound != inbound {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: fmt.Sprintf("transformer must return an %s value", outbound)}
			}
			outDoc = doc
		case *lua.LUserData:
			d, ok := unwrapDoc(v)
			if !ok {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "invalid userdata returned from transformer"}
			}
			outDoc = d
		case lua.LString:
			s := string(v)
			if len(s) > lim.MaxOutputBytes {
				return Output{}, &Error{Kind: ErrLimit, Script: src.Name, Message: "output exceeds max_message_size"}
			}
			parsed, err := parseOutboundString(outbound, s, lim)
			if err != nil {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
			}
			outDoc = parsed
		case *lua.LTable:
			if outbound != datatype.TypeJSON {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "table return is only allowed when outbound_type = json"}
			}
			encoded, err := luaToJSONBytes(L, v, "", lim)
			if err != nil {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
			}
			parsed, err := jdoc.Parse(encoded, datatype.ParseOptions{MaxDepth: lim.MaxJSONDepth, MaxSize: lim.MaxJSONBytes})
			if err != nil {
				return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: err.Error(), Cause: err}
			}
			outDoc = parsed
		default:
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: fmt.Sprintf("unsupported return type %s from transformer", ret.Type().String())}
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
		if ret == lua.LNil {
			return out, nil
		}
		if ret.Type() != lua.LTString {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "transform_response must return nil or status string"}
		}
		status := strings.ToUpper(ret.String())
		if status != "SENT" && status != "QUEUED" && status != "ERROR" {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: fmt.Sprintf("invalid response status %q", ret.String())}
		}
		out.ResponseStatus = status
		return out, nil

	case KindPreprocessor:
		if ret == lua.LNil {
			return out, nil
		}
		if ret.Type() != lua.LTString {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "preprocess must return string or nil"}
		}
		s := ret.String()
		if len(s) > lim.MaxOutputBytes {
			return Output{}, &Error{Kind: ErrLimit, Script: src.Name, Message: "preprocess output exceeds max_message_size"}
		}
		out.RawString = s
		out.HasRawString = true
		return out, nil

	case KindAckBuilder:
		if ret == lua.LNil {
			return out, nil
		}
		if ret.Type() != lua.LTString {
			return Output{}, &Error{Kind: ErrRuntime, Script: src.Name, Message: "build_ack must return string or nil"}
		}
		out.RawString = ret.String()
		out.HasRawString = true
		return out, nil

	default:
		return out, nil
	}
}

func parseOutboundString(outbound, s string, lim Limits) (datatype.Document, error) {
	switch outbound {
	case datatype.TypeHL7v2:
		m, err := hl7v2.Parse([]byte(s), hl7v2.ParseOptions{MaxSize: lim.MaxOutputBytes})
		if err != nil {
			return nil, err
		}
		return m.AsDocument(), nil
	case datatype.TypeJSON:
		return jdoc.Parse([]byte(s), datatype.ParseOptions{MaxSize: lim.MaxJSONBytes, MaxDepth: lim.MaxJSONDepth})
	case datatype.TypeXML:
		return xml.Parse([]byte(s), datatype.ParseOptions{MaxSize: lim.MaxOutputBytes, MaxDepth: lim.MaxJSONDepth})
	default:
		return datatype.NewRaw([]byte(s)), nil
	}
}

func normalizeDocInput(v any) datatype.Document {
	switch d := v.(type) {
	case nil:
		return datatype.NewRaw(nil)
	case datatype.Document:
		return d
	case *hl7v2.Message:
		if d == nil {
			return datatype.NewRaw(nil)
		}
		return d.AsDocument()
	case string:
		return datatype.NewRaw([]byte(d))
	case []byte:
		return datatype.NewRaw(d)
	default:
		return datatype.NewRaw(nil)
	}
}

type docWrap struct {
	doc        datatype.Document
	respStatus string
	respText   string
}

func unwrapDoc(ud *lua.LUserData) (datatype.Document, bool) {
	if ud == nil {
		return nil, false
	}
	if dw, ok := ud.Value.(*docWrap); ok && dw.doc != nil {
		return dw.doc, true
	}
	return nil, false
}

func unwrapHL7(doc datatype.Document) (*hl7v2.Message, bool) {
	type hl7Unwrapper interface {
		Unwrap() *hl7v2.Message
	}
	if u, ok := doc.(hl7Unwrapper); ok {
		return u.Unwrap(), true
	}
	return nil, false
}

func newDocUserdata(L *lua.LState, st *runState, doc datatype.Document, respStatus, respText string) *lua.LUserData {
	ud := L.NewUserData()
	dw := &docWrap{doc: doc, respStatus: respStatus, respText: respText}
	ud.Value = dw

	methods := map[string]lua.LGFunction{
		"type": func(L *lua.LState) int {
			L.Push(lua.LString(dw.doc.Type()))
			return 1
		},
		"get": func(L *lua.LState) int {
			path := L.CheckString(2)
			v, ok := dw.doc.Get(path)
			if !ok {
				L.Push(lua.LNil)
				return 1
			}
			L.Push(lua.LString(v))
			return 1
		},
		"get_all": func(L *lua.LState) int {
			path := L.CheckString(2)
			vals := dw.doc.GetAll(path)
			if len(vals) > st.limits.MaxTableElements {
				L.RaiseError("limit exceeded: get_all exceeded %d elements", st.limits.MaxTableElements)
				return 0
			}
			tbl := L.NewTable()
			for i, v := range vals {
				tbl.RawSetInt(i+1, lua.LString(v))
			}
			L.Push(tbl)
			return 1
		},
		"set": func(L *lua.LState) int {
			path := L.CheckString(2)
			lv := L.Get(3)
			if jd, ok := dw.doc.(*jdoc.Document); ok {
				if lv != lua.LNil && lv.Type() != lua.LTString {
					gv, err := luaToGoValue(L, lv, 0, st.limits.MaxJSONDepth)
					if err != nil {
						L.RaiseError("%v", err)
						return 0
					}
					if err := jd.SetAny(path, gv); err != nil {
						L.RaiseError("%v", err)
					}
					return 0
				}
			}
			val := L.OptString(3, "")
			if err := dw.doc.Set(path, val); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"delete": func(L *lua.LState) int {
			path := L.CheckString(2)
			if err := dw.doc.Delete(path); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"exists": func(L *lua.LState) int {
			path := L.CheckString(2)
			L.Push(lua.LBool(dw.doc.Exists(path)))
			return 1
		},
		"count": func(L *lua.LState) int {
			path := L.CheckString(2)
			L.Push(lua.LNumber(dw.doc.Count(path)))
			return 1
		},
		"clone": func(L *lua.LState) int {
			L.Push(newDocUserdata(L, st, dw.doc.Clone(), dw.respStatus, dw.respText))
			return 1
		},
		"to_string": func(L *lua.LState) int {
			b, err := dw.doc.Serialize()
			if err != nil {
				L.RaiseError("%v", err)
				return 0
			}
			if len(b) > st.limits.MaxStringBytes {
				L.RaiseError("limit exceeded: to_string > %d bytes", st.limits.MaxStringBytes)
				return 0
			}
			L.Push(lua.LString(b))
			return 1
		},
		"each": func(L *lua.LState) int {
			path := L.CheckString(2)
			var nodes []datatype.Node
			for n := range dw.doc.Each(path) {
				nodes = append(nodes, n)
				if len(nodes) > st.limits.MaxTableElements {
					L.RaiseError("limit exceeded: each exceeded %d nodes", st.limits.MaxTableElements)
					return 0
				}
			}
			idx := 0
			iterFn := L.NewFunction(func(L *lua.LState) int {
				if idx >= len(nodes) {
					return 0
				}
				node := nodes[idx]
				idx++
				L.Push(newNodeUserdata(L, node))
				return 1
			})
			L.Push(iterFn)
			return 1
		},
		// HL7 extras
		"get_raw": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("get_raw only supported on hl7v2 documents")
				return 0
			}
			v, exists := m.GetRaw(L.CheckString(2))
			if !exists {
				L.Push(lua.LNil)
				return 1
			}
			L.Push(lua.LString(v))
			return 1
		},
		"set_raw": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("set_raw only supported on hl7v2 documents")
				return 0
			}
			if err := m.SetRaw(L.CheckString(2), L.CheckString(3)); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"set_null": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("set_null only supported on hl7v2 documents")
				return 0
			}
			if err := m.SetNull(L.CheckString(2)); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"is_null": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("is_null only supported on hl7v2 documents")
				return 0
			}
			L.Push(lua.LBool(m.IsNull(L.CheckString(2))))
			return 1
		},
		"add_segment": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("add_segment only supported on hl7v2 documents")
				return 0
			}
			raw := L.CheckString(2)
			after := L.OptString(3, "")
			if err := m.AddSegment(raw, after); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"remove_segment": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("remove_segment only supported on hl7v2 documents")
				return 0
			}
			name := L.CheckString(2)
			idx := L.OptInt(3, 1)
			if err := m.RemoveSegment(name, idx); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"ack": func(L *lua.LState) int {
			m, ok := unwrapHL7(dw.doc)
			if !ok {
				L.RaiseError("ack only supported on hl7v2 documents")
				return 0
			}
			code := hl7v2.AckCode(strings.ToUpper(L.OptString(2, "AA")))
			text := L.OptString(3, "")
			mode := hl7v2.AckOriginal
			if strings.HasPrefix(string(code), "C") {
				mode = hl7v2.AckEnhanced
			}
			ackMsg, err := hl7v2.BuildACK(m, hl7v2.AckOptions{Mode: mode, Code: code, Text: text})
			if err != nil {
				L.RaiseError("%v", err)
				return 0
			}
			L.Push(newDocUserdata(L, st, ackMsg.AsDocument(), "", ""))
			return 1
		},
		// JSON extras
		"to_table": func(L *lua.LState) int {
			jd, ok := dw.doc.(*jdoc.Document)
			if !ok {
				L.RaiseError("to_table only supported on json documents")
				return 0
			}
			lv, err := goToLuaValue(L, jd.ToAny(), st.limits)
			if err != nil {
				L.RaiseError("%v", err)
				return 0
			}
			L.Push(lv)
			return 1
		},
		"from_table": func(L *lua.LState) int {
			jd, ok := dw.doc.(*jdoc.Document)
			if !ok {
				L.RaiseError("from_table only supported on json documents")
				return 0
			}
			tbl := L.CheckAny(2)
			gv, err := luaToGoValue(L, tbl, 0, st.limits.MaxJSONDepth)
			if err != nil {
				L.RaiseError("%v", err)
				return 0
			}
			if err := jd.FromAny(gv); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		// XML extras
		"set_attr": func(L *lua.LState) int {
			xd, ok := dw.doc.(*xml.Document)
			if !ok {
				L.RaiseError("set_attr only supported on xml documents")
				return 0
			}
			if err := xd.SetAttr(L.CheckString(2), L.CheckString(3), L.CheckString(4)); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
		"append": func(L *lua.LState) int {
			xd, ok := dw.doc.(*xml.Document)
			if !ok {
				L.RaiseError("append only supported on xml documents")
				return 0
			}
			if err := xd.AppendXML(L.CheckString(2), []byte(L.CheckString(3))); err != nil {
				L.RaiseError("%v", err)
			}
			return 0
		},
	}

	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		if key == "status" {
			L.Push(lua.LString(dw.respStatus))
			return 1
		}
		if key == "text" {
			L.Push(lua.LString(dw.respText))
			return 1
		}
		if fn, ok := methods[key]; ok {
			L.Push(L.NewFunction(fn))
			return 1
		}
		return 0
	}))
	L.SetMetatable(ud, mt)
	return ud
}

func newNodeUserdata(L *lua.LState, node datatype.Node) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = node
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	idx := L.NewTable()
	idx.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		rel := L.OptString(2, ".")
		v, ok := node.Get(rel)
		if !ok {
			L.Push(lua.LNil)
			return 1
		}
		L.Push(lua.LString(v))
		return 1
	}))
	idx.RawSetString("path", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(node.Path()))
		return 1
	}))
	mt.RawSetString("__index", idx)
	L.SetMetatable(ud, mt)
	return ud
}

func newCtxUserdata(L *lua.LState, st *runState) *lua.LUserData {
	in := st.input
	fields := L.NewTable()
	fields.RawSetString("message_id", int64ToLua(in.MessageID))
	fields.RawSetString("connector_id", int64ToLua(in.ConnectorID))
	fields.RawSetString("flow_id", lua.LString(in.FlowID))
	fields.RawSetString("flow_name", lua.LString(in.FlowName))
	fields.RawSetString("connector_name", lua.LString(in.ConnectorName))
	recTime := in.ReceivedAt
	if recTime.IsZero() {
		recTime = st.engine.clock.Now()
	}
	fields.RawSetString("received_at", lua.LString(recTime.UTC().Format(time.RFC3339Nano)))

	fields.RawSetString("source_map", newLocalMapUserdata(L, cloneAnyMap(in.SourceMap), true, st.limits))
	fields.RawSetString("flow_map", newLocalMapUserdata(L, st.flowMap, false, st.limits))
	fields.RawSetString("connector_map", newLocalMapUserdata(L, st.connectorMap, false, st.limits))
	respAny := make(map[string]any, len(in.ResponseMap))
	for k, v := range in.ResponseMap {
		respAny[k] = v
	}
	fields.RawSetString("response_map", newLocalMapUserdata(L, respAny, true, st.limits))
	fields.RawSetString("config", newLocalMapUserdata(L, cloneAnyMap(in.ConfigMap), true, st.limits))

	var gfm MapBackend = in.GlobalFlowBackend
	if gfm == nil {
		if in.GlobalFlowMap != nil {
			gfm = in.GlobalFlowMap
		} else {
			gfm = NewSharedMap(st.limits.MaxGlobalFlowBytes, st.limits.MaxMapValueBytes)
		}
	}
	fields.RawSetString("global_flow_map", newSharedMapUserdata(L, gfm, st.limits))
	if in.DisableGlobalMap {
		fields.RawSetString("global_map", newDisabledMapUserdata(L))
	} else {
		var gm MapBackend = in.GlobalBackend
		if gm == nil {
			if in.GlobalMap != nil {
				gm = in.GlobalMap
			} else {
				gm = NewSharedMap(st.limits.MaxGlobalBytes, st.limits.MaxMapValueBytes)
			}
		}
		fields.RawSetString("global_map", newSharedMapUserdata(L, gm, st.limits))
	}
	fields.RawSetString("metadata", newMetadataUserdata(L, st))
	fields.RawSetString("log", newLogUserdata(L, st))

	ud := L.NewUserData()
	ud.Value = st
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", fields)
	mt.RawSetString("__newindex", L.NewFunction(func(L *lua.LState) int {
		L.RaiseError("ctx is read-only")
		return 0
	}))
	L.SetMetatable(ud, mt)
	return ud
}

func int64ToLua(v int64) lua.LValue {
	if v > maxSafeJSInt || v < -maxSafeJSInt {
		return lua.LString(strconv.FormatInt(v, 10))
	}
	return lua.LNumber(v)
}

func cloneAnyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func newLocalMapUserdata(L *lua.LState, m map[string]any, readOnly bool, lim Limits) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = m
	tbl := L.NewTable()
	tbl.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		val, ok := m[key]
		if !ok {
			if L.GetTop() >= 3 {
				L.Push(L.Get(3))
				return 1
			}
			L.Push(lua.LNil)
			return 1
		}
		lv, err := goToLuaValue(L, val, lim)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		L.Push(lv)
		return 1
	}))
	tbl.RawSetString("has", L.NewFunction(func(L *lua.LState) int {
		_, ok := m[L.CheckString(2)]
		L.Push(lua.LBool(ok))
		return 1
	}))
	tbl.RawSetString("keys", L.NewFunction(func(L *lua.LState) int {
		out := L.NewTable()
		i := 1
		for k := range m {
			out.RawSetInt(i, lua.LString(k))
			i++
		}
		L.Push(out)
		return 1
	}))
	tbl.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		if readOnly {
			L.RaiseError("map is read-only")
			return 0
		}
		key := L.CheckString(2)
		if len(key) > 256 {
			L.RaiseError("map key exceeds 256 bytes")
			return 0
		}
		val := L.Get(3)
		if val == lua.LNil {
			delete(m, key)
			return 0
		}
		gv, err := luaToMapValue(L, val, lim)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		m[key] = gv
		return 0
	}))
	tbl.RawSetString("delete", L.NewFunction(func(L *lua.LState) int {
		if readOnly {
			L.RaiseError("map is read-only")
			return 0
		}
		delete(m, L.CheckString(2))
		return 0
	}))

	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", tbl)
	L.SetMetatable(ud, mt)
	return ud
}

func newSharedMapUserdata(L *lua.LState, sm MapBackend, lim Limits) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = sm
	tbl := L.NewTable()
	tbl.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		val, ok := sm.Get(key)
		if !ok {
			if L.GetTop() >= 3 {
				L.Push(L.Get(3))
				return 1
			}
			L.Push(lua.LNil)
			return 1
		}
		lv, err := goToLuaValue(L, val, lim)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		L.Push(lv)
		return 1
	}))
	tbl.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		val := L.Get(3)
		if val == lua.LNil {
			sm.Delete(key)
			return 0
		}
		gv, err := luaToMapValue(L, val, lim)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		if err := sm.Set(key, gv); err != nil {
			L.RaiseError("%v", err)
		}
		return 0
	}))
	tbl.RawSetString("delete", L.NewFunction(func(L *lua.LState) int {
		sm.Delete(L.CheckString(2))
		return 0
	}))
	tbl.RawSetString("has", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(sm.Has(L.CheckString(2))))
		return 1
	}))
	tbl.RawSetString("keys", L.NewFunction(func(L *lua.LState) int {
		keys := sm.Keys()
		out := L.NewTable()
		for i, k := range keys {
			out.RawSetInt(i+1, lua.LString(k))
		}
		L.Push(out)
		return 1
	}))
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", tbl)
	L.SetMetatable(ud, mt)
	return ud
}

func newDisabledMapUserdata(L *lua.LState) *lua.LUserData {
	ud := L.NewUserData()
	deny := L.NewFunction(func(L *lua.LState) int {
		L.RaiseError("global_map is disabled (engine.allow_global_map = false); use ctx.global_flow_map instead")
		return 0
	})
	tbl := L.NewTable()
	for _, m := range []string{"get", "set", "delete", "has", "keys"} {
		tbl.RawSetString(m, deny)
	}
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", tbl)
	L.SetMetatable(ud, mt)
	return ud
}

func luaToMapValue(L *lua.LState, val lua.LValue, lim Limits) (any, error) {
	gv, err := luaToGoValue(L, val, 0, 32)
	if err != nil {
		return nil, err
	}
	b, err := stdjson.Marshal(gv)
	if err != nil {
		return nil, err
	}
	if len(b) > lim.MaxMapValueBytes {
		return nil, fmt.Errorf("map value exceeds %d bytes", lim.MaxMapValueBytes)
	}
	return gv, nil
}

func newMetadataUserdata(L *lua.LState, st *runState) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = st
	tbl := L.NewTable()
	tbl.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		val, ok := st.metadata[key]
		if !ok || val == nil {
			L.Push(lua.LNil)
			return 1
		}
		lv, err := goToLuaValue(L, val, st.limits)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		L.Push(lv)
		return 1
	}))
	tbl.RawSetString("set", L.NewFunction(func(L *lua.LState) int {
		name := L.CheckString(2)
		if st.metaSetCount >= st.limits.MaxMetadataSets {
			L.RaiseError("limit exceeded: metadata sets > %d", st.limits.MaxMetadataSets)
			return 0
		}
		colType, ok := st.input.MetadataSchema[name]
		if !ok {
			L.RaiseError("unknown metadata column '%s'", name)
			return 0
		}
		lv := L.Get(3)
		coerced, err := coerceMetadataValue(colType, lv)
		if err != nil {
			L.RaiseError("metadata column '%s': %v", name, err)
			return 0
		}
		st.metaSetCount++
		if coerced == nil {
			delete(st.metadata, name)
		} else {
			st.metadata[name] = coerced
		}
		return 0
	}))
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", tbl)
	L.SetMetatable(ud, mt)
	return ud
}

func coerceMetadataValue(t MetadataType, lv lua.LValue) (any, error) {
	if lv == lua.LNil {
		return nil, nil
	}
	switch t {
	case MetaString:
		var s string
		switch v := lv.(type) {
		case lua.LString:
			s = string(v)
		case lua.LNumber:
			f := float64(v)
			if !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= -maxSafeJSInt && f <= maxSafeJSInt {
				s = strconv.FormatInt(int64(f), 10)
			} else {
				s = strconv.FormatFloat(f, 'g', 17, 64)
			}
		case lua.LBool:
			s = strconv.FormatBool(bool(v))
		default:
			return nil, fmt.Errorf("expected string, number, or boolean (got %s)", lv.Type().String())
		}
		if len(s) > 4096 {
			return nil, errors.New("string metadata exceeds 4 KiB")
		}
		return s, nil

	case MetaInt:
		switch v := lv.(type) {
		case lua.LNumber:
			f := float64(v)
			if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
				return nil, fmt.Errorf("non-integral number %v for Int column", f)
			}
			return int64(f), nil
		case lua.LString:
			n, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid integer %q", string(v))
			}
			return n, nil
		default:
			return nil, fmt.Errorf("expected integer, got %s", lv.Type().String())
		}

	case MetaDouble:
		switch v := lv.(type) {
		case lua.LNumber:
			f := float64(v)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, errors.New("NaN/Inf not allowed")
			}
			return f, nil
		case lua.LString:
			f, err := strconv.ParseFloat(strings.TrimSpace(string(v)), 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("invalid float %q", string(v))
			}
			return f, nil
		default:
			return nil, fmt.Errorf("expected float, got %s", lv.Type().String())
		}

	case MetaBool:
		switch v := lv.(type) {
		case lua.LBool:
			return bool(v), nil
		case lua.LNumber:
			if float64(v) == 0 {
				return false, nil
			}
			if float64(v) == 1 {
				return true, nil
			}
			return nil, fmt.Errorf("invalid numeric bool %v", v)
		case lua.LString:
			switch strings.ToLower(strings.TrimSpace(string(v))) {
			case "true", "1":
				return true, nil
			case "false", "0":
				return false, nil
			default:
				return nil, fmt.Errorf("invalid bool string %q", string(v))
			}
		default:
			return nil, fmt.Errorf("expected bool, got %s", lv.Type().String())
		}

	case MetaTimestamp:
		switch v := lv.(type) {
		case lua.LNumber:
			return nil, errors.New("numbers not accepted for Timestamp metadata")
		case *lua.LUserData:
			if ts, ok := v.Value.(hl7v2.TS); ok {
				return ts.Time.UTC(), nil
			}
			if tm, ok := v.Value.(time.Time); ok {
				return tm.UTC(), nil
			}
			return nil, errors.New("unsupported userdata for Timestamp")
		case lua.LString:
			s := strings.TrimSpace(string(v))
			if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
				return tm.UTC(), nil
			}
			if ts, err := hl7v2.ParseTS(s, time.UTC); err == nil {
				return ts.Time.UTC(), nil
			}
			return nil, fmt.Errorf("invalid Timestamp %q", s)
		default:
			return nil, fmt.Errorf("expected Timestamp string or datetime object, got %s", lv.Type().String())
		}
	default:
		return nil, fmt.Errorf("unsupported column type %q", t)
	}
}

func newLogUserdata(L *lua.LState, st *runState) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = st
	logFn := func(level string) lua.LGFunction {
		return func(L *lua.LState) int {
			if len(st.logs) >= st.limits.MaxLogLines {
				st.logDropped = true
				return 0
			}
			n := L.GetTop()
			parts := make([]string, 0, n-1)
			for i := 2; i <= n; i++ {
				parts = append(parts, L.ToStringMeta(L.Get(i)).String())
			}
			msg := strings.Join(parts, " ")
			if len(msg) > st.limits.MaxLogLineBytes {
				suffix := "...(truncated)"
				cut := st.limits.MaxLogLineBytes - len(suffix)
				if cut < 0 {
					cut = 0
				}
				msg = msg[:cut] + suffix
			}
			st.logs = append(st.logs, LogEntry{
				Level:   level,
				Message: msg,
				Time:    st.engine.clock.Now(),
			})
			return 0
		}
	}
	tbl := L.NewTable()
	for _, lvl := range []string{"debug", "info", "warn", "error"} {
		tbl.RawSetString(lvl, L.NewFunction(logFn(lvl)))
	}
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", tbl)
	L.SetMetatable(ud, mt)
	return ud
}

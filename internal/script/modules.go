// SPDX-License-Identifier: MPL-2.0

package script

import (
	"bytes"
	"container/list"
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
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/convert"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
	lua "github.com/yuin/gopher-lua"
)

const (
	metaJSONNull   = "jc.json.null"
	metaJSONArray  = "jc.json.array_mt"
	metaJSONObject = "jc.json.object_mt"
)

func (e *Engine) installModules(L *lua.LState, g *lua.LTable, lim Limits) {
	installJSONModule(L, g, lim)
	installXMLModule(L, g, lim)
	installHL7Module(L, g, lim, e.clock.Now)
	installConvertModule(L, g)
	installTimeModule(L, g, e.clock.Now)
	installUTF8Module(L, g, lim)
	installEncodingHashUUIDModules(L, g, lim)
	installRegexpModule(L, g, lim)
	installLookupModule(L, g, e.lookups)
	installTemplateModule(L, g, lim)
}

func installJSONModule(L *lua.LState, g *lua.LTable, lim Limits) {
	nullUD := L.NewUserData()
	nullUD.Value = struct{}{}
	nullMT := L.NewTable()
	nullMT.RawSetString("__metatable", lua.LString(metaJSONNull))
	nullMT.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString("null"))
		return 1
	}))
	L.SetMetatable(nullUD, nullMT)

	arrayMT := L.NewTable()
	arrayMT.RawSetString("__metatable", lua.LString(metaJSONArray))
	objectMT := L.NewTable()
	objectMT.RawSetString("__metatable", lua.LString(metaJSONObject))

	mod := L.NewTable()
	mod.RawSetString("null", nullUD)
	mod.RawSetString("array_mt", arrayMT)
	mod.RawSetString("object_mt", objectMT)

	mod.RawSetString("array", L.NewFunction(func(L *lua.LState) int {
		t := L.OptTable(1, L.NewTable())
		L.SetMetatable(t, arrayMT)
		L.Push(t)
		return 1
	}))
	mod.RawSetString("object", L.NewFunction(func(L *lua.LState) int {
		t := L.OptTable(1, L.NewTable())
		L.SetMetatable(t, objectMT)
		L.Push(t)
		return 1
	}))

	mod.RawSetString("decode", L.NewFunction(func(L *lua.LState) int {
		text := L.CheckString(1)
		bigAsStr := true
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
			opts := L.CheckTable(2)
			if v := opts.RawGetString("big_as_string"); v.Type() == lua.LTBool {
				bigAsStr = lua.LVAsBool(v)
			}
		}
		if len(text) > lim.MaxJSONBytes {
			L.Push(lua.LNil)
			L.Push(lua.LString("JSON input exceeds max size"))
			return 2
		}
		dec := stdjson.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		if extra, err := dec.Token(); err != io.EOF {
			L.Push(lua.LNil)
			L.Push(lua.LString(fmt.Sprintf("unexpected trailing JSON token %v", extra)))
			return 2
		}
		lv, err := jsonAnyToLua(L, v, nullUD, arrayMT, objectMT, bigAsStr, 0, lim)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lv)
		return 1
	}))

	mod.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		val := L.Get(1)
		indent := ""
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
			if iv := L.CheckTable(2).RawGetString("indent"); iv.Type() == lua.LTString {
				indent = iv.String()
			}
		}
		b, err := luaToJSONBytes(L, val, indent, lim)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		if len(b) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: encoded JSON > %d bytes", lim.MaxStringBytes)
			return 0
		}
		L.Push(lua.LString(b))
		return 1
	}))

	mod.RawSetString("parse", L.NewFunction(func(L *lua.LState) int {
		text := L.CheckString(1)
		doc, err := jdoc.Parse([]byte(text), datatype.ParseOptions{MaxSize: lim.MaxJSONBytes, MaxDepth: lim.MaxJSONDepth})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(newDocUserdata(L, &runState{limits: lim}, doc, "", ""))
		return 1
	}))

	g.RawSetString("json", mod)
}

func jsonAnyToLua(L *lua.LState, v any, nullUD *lua.LUserData, arrMT, objMT *lua.LTable, bigAsStr bool, depth int, lim Limits) (lua.LValue, error) {
	if depth > lim.MaxJSONDepth {
		return nil, jdoc.ErrTooDeep
	}
	switch x := v.(type) {
	case nil:
		return nullUD, nil
	case bool:
		return lua.LBool(x), nil
	case string:
		return lua.LString(x), nil
	case stdjson.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				if bigAsStr && (n > maxSafeJSInt || n < -maxSafeJSInt) {
					return lua.LString(s), nil
				}
				return lua.LNumber(float64(n)), nil
			}
		}
		f, err := x.Float64()
		if err != nil {
			return lua.LString(s), nil
		}
		return lua.LNumber(f), nil
	case []any:
		t := L.NewTable()
		L.SetMetatable(t, arrMT)
		for i, el := range x {
			lv, err := jsonAnyToLua(L, el, nullUD, arrMT, objMT, bigAsStr, depth+1, lim)
			if err != nil {
				return nil, err
			}
			t.RawSetInt(i+1, lv)
		}
		return t, nil
	case map[string]any:
		t := L.NewTable()
		L.SetMetatable(t, objMT)
		for k, val := range x {
			lv, err := jsonAnyToLua(L, val, nullUD, arrMT, objMT, bigAsStr, depth+1, lim)
			if err != nil {
				return nil, err
			}
			t.RawSetString(k, lv)
		}
		return t, nil
	default:
		return nil, fmt.Errorf("unsupported JSON type %T", v)
	}
}

func isSentinelNull(L *lua.LState, v lua.LValue) bool {
	ud, ok := v.(*lua.LUserData)
	if !ok {
		return false
	}
	mt := L.GetMetatable(ud)
	if tbl, ok := mt.(*lua.LTable); ok {
		return tbl.RawGetString("__metatable") == lua.LString(metaJSONNull)
	}
	return false
}

func luaToJSONBytes(L *lua.LState, val lua.LValue, indent string, lim Limits) ([]byte, error) {
	visited := make(map[*lua.LTable]bool)
	var buf bytes.Buffer
	if err := encodeLuaJSON(L, &buf, val, indent, 0, lim, visited); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeLuaJSON(L *lua.LState, buf *bytes.Buffer, v lua.LValue, indent string, level int, lim Limits, visited map[*lua.LTable]bool) error {
	if level > lim.MaxJSONDepth {
		return jdoc.ErrTooDeep
	}
	if v == lua.LNil || isSentinelNull(L, v) {
		buf.WriteString("null")
		return nil
	}
	switch x := v.(type) {
	case lua.LBool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case lua.LNumber:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return errors.New("JSON cannot encode NaN or Infinity")
		}
		b, err := stdjson.Marshal(f)
		if err != nil {
			return err
		}
		buf.Write(b)
	case lua.LString:
		b, err := stdjson.Marshal(string(x))
		if err != nil {
			return err
		}
		buf.Write(b)
	case *lua.LTable:
		if visited[x] {
			return errors.New("cycle detected in JSON encode")
		}
		visited[x] = true
		defer delete(visited, x)

		isArr, maxIdx := classifyLuaTableForJSON(L, x)
		if isArr {
			buf.WriteByte('[')
			for i := 1; i <= maxIdx; i++ {
				if i > 1 {
					buf.WriteByte(',')
				}
				if indent != "" {
					buf.WriteByte('\n')
					buf.WriteString(strings.Repeat(indent, level+1))
				}
				if err := encodeLuaJSON(L, buf, x.RawGetInt(i), indent, level+1, lim, visited); err != nil {
					return err
				}
			}
			if maxIdx > 0 && indent != "" {
				buf.WriteByte('\n')
				buf.WriteString(strings.Repeat(indent, level))
			}
			buf.WriteByte(']')
			return nil
		}

		// Object: sort keys bytewise cleanly for deterministic output
		var keys []string
		kv := make(map[string]lua.LValue)
		var encErr error
		x.ForEach(func(k, val lua.LValue) {
			if val == lua.LNil {
				return
			}
			var ks string
			switch kt := k.(type) {
			case lua.LString:
				ks = string(kt)
			case lua.LNumber:
				ks = strconv.FormatFloat(float64(kt), 'g', -1, 64)
			default:
				encErr = fmt.Errorf("unsupported table key type %s", k.Type().String())
				return
			}
			keys = append(keys, ks)
			kv[ks] = val
		})
		if encErr != nil {
			return encErr
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if indent != "" {
				buf.WriteByte('\n')
				buf.WriteString(strings.Repeat(indent, level+1))
			}
			kb, _ := stdjson.Marshal(k)
			buf.Write(kb)
			if indent != "" {
				buf.WriteString(": ")
			} else {
				buf.WriteByte(':')
			}
			if err := encodeLuaJSON(L, buf, kv[k], indent, level+1, lim, visited); err != nil {
				return err
			}
		}
		if len(keys) > 0 && indent != "" {
			buf.WriteByte('\n')
			buf.WriteString(strings.Repeat(indent, level))
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported value type %s for JSON encode", v.Type().String())
	}
	return nil
}

func classifyLuaTableForJSON(L *lua.LState, t *lua.LTable) (bool, int) {
	if mt, ok := L.GetMetatable(t).(*lua.LTable); ok {
		tag := mt.RawGetString("__metatable")
		if tag == lua.LString(metaJSONObject) {
			return false, 0
		}
		if tag == lua.LString(metaJSONArray) {
			return true, t.Len()
		}
	}
	count := 0
	maxInt := 0
	allSeq := true
	t.ForEach(func(k, _ lua.LValue) {
		count++
		num, ok := k.(lua.LNumber)
		if !ok {
			allSeq = false
			return
		}
		f := float64(num)
		if math.Trunc(f) != f || f < 1 {
			allSeq = false
			return
		}
		idx := int(f)
		if idx > maxInt {
			maxInt = idx
		}
	})
	if count == 0 {
		return false, 0
	}
	return allSeq && maxInt == count, maxInt
}

func goToLuaValue(L *lua.LState, v any, lim Limits) (lua.LValue, error) {
	switch x := v.(type) {
	case nil:
		return lua.LNil, nil
	case bool:
		return lua.LBool(x), nil
	case string:
		return lua.LString(x), nil
	case int:
		return int64ToLua(int64(x)), nil
	case int64:
		return int64ToLua(x), nil
	case float64:
		return lua.LNumber(x), nil
	case stdjson.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return int64ToLua(n), nil
			}
		}
		f, err := x.Float64()
		if err != nil {
			return lua.LString(s), nil
		}
		return lua.LNumber(f), nil
	case []any:
		t := L.NewTable()
		for i, el := range x {
			lv, err := goToLuaValue(L, el, lim)
			if err != nil {
				return nil, err
			}
			t.RawSetInt(i+1, lv)
		}
		return t, nil
	case map[string]any:
		t := L.NewTable()
		for k, val := range x {
			lv, err := goToLuaValue(L, val, lim)
			if err != nil {
				return nil, err
			}
			t.RawSetString(k, lv)
		}
		return t, nil
	default:
		return lua.LString(fmt.Sprint(v)), nil
	}
}

func luaToGoValue(L *lua.LState, v lua.LValue, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("table nesting exceeds max depth")
	}
	if v == lua.LNil || isSentinelNull(L, v) {
		return nil, nil
	}
	switch x := v.(type) {
	case lua.LBool:
		return bool(x), nil
	case lua.LString:
		return string(x), nil
	case lua.LNumber:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errors.New("NaN/Inf numbers are not supported")
		}
		if f > maxSafeJSInt || f < -maxSafeJSInt {
			return nil, errors.New("numbers beyond 2^53 are not supported as map/JSON numbers; use string")
		}
		return f, nil
	case *lua.LTable:
		isArr, maxIdx := classifyLuaTableForJSON(L, x)
		if isArr {
			arr := make([]any, maxIdx)
			for i := 1; i <= maxIdx; i++ {
				item, err := luaToGoValue(L, x.RawGetInt(i), depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				arr[i-1] = item
			}
			return arr, nil
		}
		out := make(map[string]any)
		var convErr error
		x.ForEach(func(k, val lua.LValue) {
			if convErr != nil {
				return
			}
			var ks string
			switch kt := k.(type) {
			case lua.LString:
				ks = string(kt)
			case lua.LNumber:
				ks = strconv.FormatFloat(float64(kt), 'g', -1, 64)
			default:
				convErr = fmt.Errorf("unsupported table key type %s", k.Type().String())
				return
			}
			gv, err := luaToGoValue(L, val, depth+1, maxDepth)
			if err != nil {
				convErr = err
				return
			}
			out[ks] = gv
		})
		if convErr != nil {
			return nil, convErr
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported value type %s (functions/userdata/threads disallowed)", v.Type().String())
	}
}

func installXMLModule(L *lua.LState, g *lua.LTable, lim Limits) {
	mod := L.NewTable()
	mod.RawSetString("parse", L.NewFunction(func(L *lua.LState) int {
		doc, err := xml.Parse([]byte(L.CheckString(1)), datatype.ParseOptions{MaxSize: lim.MaxOutputBytes, MaxDepth: lim.MaxJSONDepth})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(newDocUserdata(L, &runState{limits: lim}, doc, "", ""))
		return 1
	}))
	mod.RawSetString("serialize", L.NewFunction(func(L *lua.LState) int {
		ud := L.CheckUserData(1)
		d, ok := unwrapDoc(ud)
		if !ok {
			L.RaiseError("expected XML document")
			return 0
		}
		xd, ok := d.(*xml.Document)
		if !ok {
			L.RaiseError("expected XML document")
			return 0
		}
		indent := ""
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
			indent = L.CheckTable(2).RawGetString("indent").String()
			if L.CheckTable(2).RawGetString("indent") == lua.LNil {
				indent = ""
			}
		}
		b, err := xd.SerializePretty(indent)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		L.Push(lua.LString(b))
		return 1
	}))
	mod.RawSetString("xpath", L.NewFunction(func(L *lua.LState) int {
		var xd *xml.Document
		arg1 := L.Get(1)
		switch a := arg1.(type) {
		case *lua.LUserData:
			d, ok := unwrapDoc(a)
			if !ok {
				L.RaiseError("expected XML document or string")
				return 0
			}
			var isXML bool
			xd, isXML = d.(*xml.Document)
			if !isXML {
				L.RaiseError("expected XML document")
				return 0
			}
		case lua.LString:
			var err error
			xd, err = xml.Parse([]byte(a), datatype.ParseOptions{MaxSize: lim.MaxOutputBytes, MaxDepth: lim.MaxJSONDepth})
			if err != nil {
				L.Push(lua.LNil)
				L.Push(lua.LString(err.Error()))
				return 2
			}
		default:
			L.RaiseError("expected XML document or string")
			return 0
		}
		expr := L.CheckString(2)
		var nsMap map[string]string
		if L.GetTop() >= 3 && L.Get(3).Type() == lua.LTTable {
			nsMap = make(map[string]string)
			L.CheckTable(3).ForEach(func(k, v lua.LValue) {
				nsMap[k.String()] = v.String()
			})
		}
		vals, err := xd.Query(expr, nsMap)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		if len(vals) > lim.MaxTableElements {
			L.RaiseError("limit exceeded: xpath > %d elements", lim.MaxTableElements)
			return 0
		}
		tbl := L.NewTable()
		for i, v := range vals {
			tbl.RawSetInt(i+1, lua.LString(v))
		}
		L.Push(tbl)
		return 1
	}))
	mod.RawSetString("escape", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(xml.Escape(L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("unescape", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(xml.Unescape(L.CheckString(1))))
		return 1
	}))
	g.RawSetString("xml", mod)
}

func installHL7Module(L *lua.LState, g *lua.LTable, lim Limits, nowFn func() time.Time) {
	tsMT := L.NewTable()
	tsMT.RawSetString("__metatable", lua.LFalse)
	tsMethods := L.NewTable()
	tsMethods.RawSetString("format", L.NewFunction(func(L *lua.LState) int {
		ud := L.CheckUserData(1)
		ts, ok := ud.Value.(hl7v2.TS)
		if !ok {
			L.RaiseError("expected hl7.datetime object")
			return 0
		}
		L.Push(lua.LString(ts.Format(L.CheckString(2))))
		return 1
	}))
	tsMethods.RawSetString("unix", L.NewFunction(func(L *lua.LState) int {
		ud := L.CheckUserData(1)
		ts, ok := ud.Value.(hl7v2.TS)
		if !ok {
			L.RaiseError("expected hl7.datetime object")
			return 0
		}
		L.Push(lua.LNumber(ts.Time.Unix()))
		return 1
	}))
	tsMethods.RawSetString("add", L.NewFunction(func(L *lua.LState) int {
		ud := L.CheckUserData(1)
		ts, ok := ud.Value.(hl7v2.TS)
		if !ok {
			L.RaiseError("expected hl7.datetime object")
			return 0
		}
		secs := L.CheckNumber(2)
		nextTS := hl7v2.TS{
			Time:      ts.Time.Add(time.Duration(float64(secs) * float64(time.Second))),
			Precision: ts.Precision,
			HasZone:   ts.HasZone,
		}
		L.Push(wrapHL7TS(L, tsMT, nextTS))
		return 1
	}))
	tsMethods.RawSetString("precision", L.NewFunction(func(L *lua.LState) int {
		ud := L.CheckUserData(1)
		ts, ok := ud.Value.(hl7v2.TS)
		if !ok {
			L.RaiseError("expected hl7.datetime object")
			return 0
		}
		L.Push(lua.LNumber(ts.Precision))
		return 1
	}))
	tsMT.RawSetString("__index", tsMethods)
	tsMT.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		ud := L.CheckUserData(1)
		ts, ok := ud.Value.(hl7v2.TS)
		if !ok {
			L.Push(lua.LString(""))
			return 1
		}
		L.Push(lua.LString(ts.String()))
		return 1
	}))

	mod := L.NewTable()
	mod.RawSetString("parse", L.NewFunction(func(L *lua.LState) int {
		text := L.CheckString(1)
		strict := false
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
			strict = lua.LVAsBool(L.CheckTable(2).RawGetString("strict"))
		}
		msg, err := hl7v2.Parse([]byte(text), hl7v2.ParseOptions{MaxSize: lim.MaxOutputBytes, Strict: strict})
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(newDocUserdata(L, &runState{limits: lim}, msg.AsDocument(), "", ""))
		return 1
	}))
	mod.RawSetString("new", L.NewFunction(func(L *lua.LState) int {
		d := hl7v2.DefaultDelimiters()
		if L.GetTop() >= 1 && L.Get(1).Type() == lua.LTString {
			ds := L.CheckString(1)
			if len(ds) >= 5 {
				d = hl7v2.Delimiters{Field: ds[0], Component: ds[1], Repetition: ds[2], Escape: ds[3], Subcomponent: ds[4]}
			}
		}
		msg, err := hl7v2.New(d)
		if err != nil {
			L.RaiseError("%v", err)
			return 0
		}
		L.Push(newDocUserdata(L, &runState{limits: lim}, msg.AsDocument(), "", ""))
		return 1
	}))
	mod.RawSetString("escape", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(hl7v2.Escape(L.CheckString(1), hl7v2.DefaultDelimiters())))
		return 1
	}))
	mod.RawSetString("unescape", L.NewFunction(func(L *lua.LState) int {
		v, _ := hl7v2.Unescape(L.CheckString(1), hl7v2.DefaultDelimiters())
		L.Push(lua.LString(v))
		return 1
	}))
	mod.RawSetString("ack", L.NewFunction(func(L *lua.LState) int {
		d, ok := unwrapDoc(L.CheckUserData(1))
		if !ok {
			L.RaiseError("expected hl7v2 document")
			return 0
		}
		m, ok := unwrapHL7(d)
		if !ok {
			L.RaiseError("expected hl7v2 document")
			return 0
		}
		code := hl7v2.AckCode(strings.ToUpper(L.CheckString(2)))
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
		L.Push(newDocUserdata(L, &runState{limits: lim}, ackMsg.AsDocument(), "", ""))
		return 1
	}))
	mod.RawSetString("datetime", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		loc := time.UTC
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTString {
			if parsedLoc, err := time.LoadLocation(L.CheckString(2)); err == nil {
				loc = parsedLoc
			}
		}
		ts, err := hl7v2.ParseTS(s, loc)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(wrapHL7TS(L, tsMT, ts))
		return 1
	}))
	mod.RawSetString("now", L.NewFunction(func(L *lua.LState) int {
		now := nowFn().UTC()
		if L.GetTop() >= 1 && L.Get(1).Type() == lua.LTString {
			if parsedLoc, err := time.LoadLocation(L.CheckString(1)); err == nil {
				now = now.In(parsedLoc)
			}
		}
		L.Push(wrapHL7TS(L, tsMT, hl7v2.TS{Time: now, Precision: hl7v2.PrecisionSecond}))
		return 1
	}))
	mod.RawSetString("format", L.NewFunction(func(L *lua.LState) int {
		arg := L.Get(1)
		var t time.Time
		switch v := arg.(type) {
		case *lua.LUserData:
			if ts, ok := v.Value.(hl7v2.TS); ok {
				t = ts.Time
			} else if tm, ok := v.Value.(time.Time); ok {
				t = tm
			} else {
				L.RaiseError("expected datetime or unix timestamp")
				return 0
			}
		case lua.LNumber:
			t = time.Unix(int64(v), 0).UTC()
		default:
			L.RaiseError("expected datetime or unix timestamp")
			return 0
		}
		prec := hl7v2.Precision(L.OptInt(2, int(hl7v2.PrecisionSecond)))
		withZone := L.OptBool(3, false)
		L.Push(lua.LString(hl7v2.FormatTS(t, prec, withZone)))
		return 1
	}))

	g.RawSetString("hl7", mod)
}

func wrapHL7TS(L *lua.LState, mt *lua.LTable, ts hl7v2.TS) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = ts
	L.SetMetatable(ud, mt)
	return ud
}

func installConvertModule(L *lua.LState, g *lua.LTable) {
	mod := L.NewTable()
	wrapDoc := func(d datatype.Document) *lua.LUserData {
		return newDocUserdata(L, &runState{limits: DefaultLimits()}, d, "", "")
	}
	mod.RawSetString("hl7_to_xml", L.NewFunction(func(L *lua.LState) int {
		d, ok := unwrapDoc(L.CheckUserData(1))
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected document"))
			return 2
		}
		m, ok := unwrapHL7(d)
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected hl7v2 document"))
			return 2
		}
		xd, err := convert.HL7ToXML(m)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(wrapDoc(xd))
		return 1
	}))
	mod.RawSetString("xml_to_hl7", L.NewFunction(func(L *lua.LState) int {
		d, ok := unwrapDoc(L.CheckUserData(1))
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected document"))
			return 2
		}
		xd, ok := d.(*xml.Document)
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected xml document"))
			return 2
		}
		m, err := convert.XMLToHL7(xd)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(wrapDoc(m.AsDocument()))
		return 1
	}))
	mod.RawSetString("hl7_to_json", L.NewFunction(func(L *lua.LState) int {
		d, ok := unwrapDoc(L.CheckUserData(1))
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected document"))
			return 2
		}
		m, ok := unwrapHL7(d)
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected hl7v2 document"))
			return 2
		}
		jd, err := convert.HL7ToJSON(m)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(wrapDoc(jd))
		return 1
	}))
	mod.RawSetString("xml_to_json", L.NewFunction(func(L *lua.LState) int {
		d, ok := unwrapDoc(L.CheckUserData(1))
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected document"))
			return 2
		}
		xd, ok := d.(*xml.Document)
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected xml document"))
			return 2
		}
		jd, err := convert.XMLToJSON(xd)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(wrapDoc(jd))
		return 1
	}))
	mod.RawSetString("json_to_xml", L.NewFunction(func(L *lua.LState) int {
		d, ok := unwrapDoc(L.CheckUserData(1))
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected document"))
			return 2
		}
		jd, ok := d.(*jdoc.Document)
		if !ok {
			L.Push(lua.LNil)
			L.Push(lua.LString("expected json document"))
			return 2
		}
		xd, err := convert.JSONToXML(jd)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(wrapDoc(xd))
		return 1
	}))
	g.RawSetString("convert", mod)
}

func installTimeModule(L *lua.LState, g *lua.LTable, nowFn func() time.Time) {
	tMT := L.NewTable()
	tMT.RawSetString("__metatable", lua.LFalse)
	methods := L.NewTable()
	methods.RawSetString("format", L.NewFunction(func(L *lua.LState) int {
		tm, ok := L.CheckUserData(1).Value.(time.Time)
		if !ok {
			L.RaiseError("expected time object")
			return 0
		}
		layout := translateTimeLayout(L.CheckString(2))
		L.Push(lua.LString(tm.Format(layout)))
		return 1
	}))
	methods.RawSetString("unix", L.NewFunction(func(L *lua.LState) int {
		tm, ok := L.CheckUserData(1).Value.(time.Time)
		if !ok {
			L.RaiseError("expected time object")
			return 0
		}
		L.Push(lua.LNumber(tm.Unix()))
		return 1
	}))
	methods.RawSetString("unix_ms", L.NewFunction(func(L *lua.LState) int {
		tm, ok := L.CheckUserData(1).Value.(time.Time)
		if !ok {
			L.RaiseError("expected time object")
			return 0
		}
		L.Push(lua.LNumber(tm.UnixMilli()))
		return 1
	}))
	methods.RawSetString("add", L.NewFunction(func(L *lua.LState) int {
		tm, ok := L.CheckUserData(1).Value.(time.Time)
		if !ok {
			L.RaiseError("expected time object")
			return 0
		}
		secs := float64(L.CheckNumber(2))
		next := tm.Add(time.Duration(secs * float64(time.Second)))
		ud := L.NewUserData()
		ud.Value = next
		L.SetMetatable(ud, tMT)
		L.Push(ud)
		return 1
	}))
	methods.RawSetString("date", L.NewFunction(func(L *lua.LState) int {
		tm, ok := L.CheckUserData(1).Value.(time.Time)
		if !ok {
			L.RaiseError("expected time object")
			return 0
		}
		L.Push(lua.LString(tm.Format("2006-01-02")))
		return 1
	}))
	tMT.RawSetString("__index", methods)

	mod := L.NewTable()
	mod.RawSetString("now", L.NewFunction(func(L *lua.LState) int {
		ud := L.NewUserData()
		ud.Value = nowFn()
		L.SetMetatable(ud, tMT)
		L.Push(ud)
		return 1
	}))
	mod.RawSetString("parse", L.NewFunction(func(L *lua.LState) int {
		txt := L.CheckString(1)
		layout := translateTimeLayout(L.CheckString(2))
		loc := time.UTC
		if L.GetTop() >= 3 && L.Get(3).Type() != lua.LTNil {
			if ud, ok := L.Get(3).(*lua.LUserData); ok {
				if zl, ok := ud.Value.(*time.Location); ok {
					loc = zl
				}
			} else if s, ok := L.Get(3).(lua.LString); ok {
				if zl, err := time.LoadLocation(string(s)); err == nil {
					loc = zl
				}
			}
		}
		tm, err := time.ParseInLocation(layout, txt, loc)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		ud := L.NewUserData()
		ud.Value = tm
		L.SetMetatable(ud, tMT)
		L.Push(ud)
		return 1
	}))
	mod.RawSetString("zone", L.NewFunction(func(L *lua.LState) int {
		loc, err := time.LoadLocation(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		ud := L.NewUserData()
		ud.Value = loc
		L.Push(ud)
		return 1
	}))
	g.RawSetString("time", mod)
}

func translateTimeLayout(layout string) string {
	if !strings.ContainsRune(layout, '%') {
		return layout
	}
	r := strings.NewReplacer(
		"%Y", "2006",
		"%m", "01",
		"%d", "02",
		"%H", "15",
		"%M", "04",
		"%S", "05",
		"%z", "-0700",
		"%Z", "MST",
		"%%", "%",
	)
	return r.Replace(layout)
}

func installUTF8Module(L *lua.LState, g *lua.LTable, lim Limits) {
	mod := L.NewTable()
	mod.RawSetString("len", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		if !utf8.ValidString(s) {
			for i := 0; i < len(s); {
				r, sz := utf8.DecodeRuneInString(s[i:])
				if r == utf8.RuneError && sz == 1 {
					L.Push(lua.LNil)
					L.Push(lua.LNumber(i + 1))
					return 2
				}
				i += sz
			}
		}
		L.Push(lua.LNumber(utf8.RuneCountInString(s)))
		return 1
	}))
	mod.RawSetString("sub", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		runes := []rune(s)
		n := len(runes)
		i := L.CheckInt(2)
		j := L.OptInt(3, -1)
		if i < 0 {
			i = n + i + 1
		}
		if j < 0 {
			j = n + j + 1
		}
		if i < 1 {
			i = 1
		}
		if j > n {
			j = n
		}
		if i > j || n == 0 {
			L.Push(lua.LString(""))
			return 1
		}
		L.Push(lua.LString(string(runes[i-1 : j])))
		return 1
	}))
	mod.RawSetString("upper", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(strings.ToUpperSpecial(unicode.CaseRanges, L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("lower", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(strings.ToLowerSpecial(unicode.CaseRanges, L.CheckString(1))))
		return 1
	}))
	mod.RawSetString("codepoints", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		t := L.NewTable()
		idx := 1
		for _, r := range s {
			if idx > lim.MaxTableElements {
				L.RaiseError("limit exceeded: utf8.codepoints")
				return 0
			}
			t.RawSetInt(idx, lua.LNumber(r))
			idx++
		}
		L.Push(t)
		return 1
	}))
	mod.RawSetString("char", L.NewFunction(func(L *lua.LState) int {
		var b strings.Builder
		n := L.GetTop()
		for i := 1; i <= n; i++ {
			cp := L.CheckInt(i)
			if cp < 0 || cp > utf8.MaxRune {
				b.WriteRune(utf8.RuneError)
			} else {
				b.WriteRune(rune(cp))
			}
		}
		L.Push(lua.LString(b.String()))
		return 1
	}))
	mod.RawSetString("valid", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LBool(utf8.ValidString(L.CheckString(1))))
		return 1
	}))
	g.RawSetString("utf8", mod)
}

func installEncodingHashUUIDModules(L *lua.LState, g *lua.LTable, lim Limits) {
	b64 := L.NewTable()
	b64.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		urlSafe := false
		pad := true
		if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
			opts := L.CheckTable(2)
			urlSafe = lua.LVAsBool(opts.RawGetString("url"))
			if pv := opts.RawGetString("pad"); pv.Type() == lua.LTBool {
				pad = lua.LVAsBool(pv)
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
			L.RaiseError("limit exceeded: base64.encode")
			return 0
		}
		L.Push(lua.LString(out))
		return 1
	}))
	b64.RawSetString("decode", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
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
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(out))
		return 1
	}))
	g.RawSetString("base64", b64)

	hx := L.NewTable()
	hx.RawSetString("encode", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(hex.EncodeToString([]byte(L.CheckString(1)))))
		return 1
	}))
	hx.RawSetString("decode", L.NewFunction(func(L *lua.LState) int {
		out, err := hex.DecodeString(L.CheckString(1))
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}
		L.Push(lua.LString(out))
		return 1
	}))
	g.RawSetString("hex", hx)

	hMod := L.NewTable()
	hMod.RawSetString("sha256", L.NewFunction(func(L *lua.LState) int {
		sum := sha256.Sum256([]byte(L.CheckString(1)))
		L.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	hMod.RawSetString("sha256_raw", L.NewFunction(func(L *lua.LState) int {
		sum := sha256.Sum256([]byte(L.CheckString(1)))
		L.Push(lua.LString(sum[:]))
		return 1
	}))
	hMod.RawSetString("sha1", L.NewFunction(func(L *lua.LState) int {
		sum := sha1.Sum([]byte(L.CheckString(1))) // #nosec G401 -- script-exposed hash.sha1 compatibility helper
		L.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	hMod.RawSetString("md5", L.NewFunction(func(L *lua.LState) int {
		sum := md5.Sum([]byte(L.CheckString(1))) // #nosec G401 -- script-exposed hash.md5 compatibility helper
		L.Push(lua.LString(hex.EncodeToString(sum[:])))
		return 1
	}))
	hMod.RawSetString("hmac_sha256", L.NewFunction(func(L *lua.LState) int {
		mac := hmac.New(sha256.New, []byte(L.CheckString(1)))
		mac.Write([]byte(L.CheckString(2)))
		L.Push(lua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	}))
	g.RawSetString("hash", hMod)

	uMod := L.NewTable()
	uMod.RawSetString("v4", L.NewFunction(func(L *lua.LState) int {
		var b [16]byte
		_, _ = rand.Read(b[:])
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		L.Push(lua.LString(formatUUID(b)))
		return 1
	}))
	uMod.RawSetString("v7", L.NewFunction(func(L *lua.LState) int {
		var b [16]byte
		_, _ = rand.Read(b[:])
		ms := uint64(max(0, time.Now().UnixMilli()))
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], ms)
		copy(b[0:6], ts[2:8])
		b[6] = (b[6] & 0x0f) | 0x70
		b[8] = (b[8] & 0x3f) | 0x80
		L.Push(lua.LString(formatUUID(b)))
		return 1
	}))
	g.RawSetString("uuid", uMod)
}

func formatUUID(b [16]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type regexpCache struct {
	mu  sync.Mutex
	m   map[string]*list.Element
	lru *list.List
	cap int
}

type reCacheItem struct {
	pat string
	re  *regexp.Regexp
}

func newRegexpCache(cap int) *regexpCache {
	return &regexpCache{m: make(map[string]*list.Element), lru: list.New(), cap: cap}
}

func (c *regexpCache) get(pat string) (*regexp.Regexp, error) {
	c.mu.Lock()
	if el, ok := c.m[pat]; ok {
		c.lru.MoveToFront(el)
		re := el.Value.(reCacheItem).re
		c.mu.Unlock()
		return re, nil
	}
	c.mu.Unlock()

	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if el, ok := c.m[pat]; ok {
		c.lru.MoveToFront(el)
		c.mu.Unlock()
		return el.Value.(reCacheItem).re, nil
	}
	el := c.lru.PushFront(reCacheItem{pat: pat, re: re})
	c.m[pat] = el
	for len(c.m) > c.cap {
		back := c.lru.Back()
		if back == nil {
			break
		}
		item := c.lru.Remove(back).(reCacheItem)
		delete(c.m, item.pat)
	}
	c.mu.Unlock()
	return re, nil
}

func installRegexpModule(L *lua.LState, g *lua.LTable, lim Limits) {
	cache := newRegexpCache(256)
	compile := func(L *lua.LState, pat, subj string) *regexp.Regexp {
		if len(subj) > lim.MaxRegexpSubject {
			L.RaiseError("limit exceeded: regexp subject > %d bytes", lim.MaxRegexpSubject)
		}
		re, err := cache.get(pat)
		if err != nil {
			L.RaiseError("invalid regexp: %v", err)
		}
		return re
	}

	mod := L.NewTable()
	mod.RawSetString("match", L.NewFunction(func(L *lua.LState) int {
		re := compile(L, L.CheckString(1), L.CheckString(2))
		subj := L.CheckString(2)
		m := re.FindStringSubmatch(subj)
		if m == nil {
			L.Push(lua.LNil)
			return 1
		}
		t := L.NewTable()
		names := re.SubexpNames()
		for i, val := range m {
			t.RawSetInt(i, lua.LString(val))
			if i > 0 && names[i] != "" {
				t.RawSetString(names[i], lua.LString(val))
			}
		}
		L.Push(t)
		return 1
	}))
	mod.RawSetString("find", L.NewFunction(func(L *lua.LState) int {
		subj := L.CheckString(2)
		re := compile(L, L.CheckString(1), subj)
		init := L.OptInt(3, 1) - 1
		if init < 0 {
			init = 0
		}
		if init > len(subj) {
			L.Push(lua.LNil)
			return 1
		}
		loc := re.FindStringIndex(subj[init:])
		if loc == nil {
			L.Push(lua.LNil)
			return 1
		}
		L.Push(lua.LNumber(init + loc[0] + 1))
		L.Push(lua.LNumber(init + loc[1]))
		return 2
	}))
	mod.RawSetString("find_all", L.NewFunction(func(L *lua.LState) int {
		subj := L.CheckString(2)
		re := compile(L, L.CheckString(1), subj)
		limit := L.OptInt(3, -1)
		matches := re.FindAllString(subj, limit)
		if len(matches) > lim.MaxTableElements {
			L.RaiseError("limit exceeded: regexp.find_all")
			return 0
		}
		t := L.NewTable()
		for i, v := range matches {
			t.RawSetInt(i+1, lua.LString(v))
		}
		L.Push(t)
		return 1
	}))
	mod.RawSetString("gsub", L.NewFunction(func(L *lua.LState) int {
		subj := L.CheckString(2)
		re := compile(L, L.CheckString(1), subj)
		replVal := L.Get(3)
		maxRepl := L.OptInt(4, -1)
		count := 0
		out := re.ReplaceAllStringFunc(subj, func(m string) string {
			if maxRepl >= 0 && count >= maxRepl {
				return m
			}
			count++
			if replFn, ok := replVal.(*lua.LFunction); ok {
				L.Push(replFn)
				L.Push(lua.LString(m))
				L.Call(1, 1)
				res := L.Get(-1).String()
				L.Pop(1)
				return res
			}
			idx := re.FindStringSubmatchIndex(m)
			if idx == nil {
				return m
			}
			return string(re.ExpandString(nil, replVal.String(), m, idx))
		})
		if len(out) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: regexp.gsub > %d bytes", lim.MaxStringBytes)
			return 0
		}
		L.Push(lua.LString(out))
		L.Push(lua.LNumber(count))
		return 2
	}))
	mod.RawSetString("test", L.NewFunction(func(L *lua.LState) int {
		re := compile(L, L.CheckString(1), L.CheckString(2))
		L.Push(lua.LBool(re.MatchString(L.CheckString(2))))
		return 1
	}))
	mod.RawSetString("escape", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(regexp.QuoteMeta(L.CheckString(1))))
		return 1
	}))
	g.RawSetString("regexp", mod)
}

func installLookupModule(L *lua.LState, g *lua.LTable, store *LookupStore) {
	mod := L.NewTable()
	mod.RawSetString("get", L.NewFunction(func(L *lua.LState) int {
		tblName := L.CheckString(1)
		key := L.CheckString(2)
		tbl, ok := store.getTable(tblName)
		if !ok {
			L.RaiseError("unknown lookup table '%s'", tblName)
			return 0
		}
		if v, exists := tbl[key]; exists {
			L.Push(lua.LString(v))
			return 1
		}
		if L.GetTop() >= 3 {
			L.Push(L.Get(3))
			return 1
		}
		L.Push(lua.LNil)
		return 1
	}))
	mod.RawSetString("has", L.NewFunction(func(L *lua.LState) int {
		tblName := L.CheckString(1)
		key := L.CheckString(2)
		tbl, ok := store.getTable(tblName)
		if !ok {
			L.RaiseError("unknown lookup table '%s'", tblName)
			return 0
		}
		_, exists := tbl[key]
		L.Push(lua.LBool(exists))
		return 1
	}))
	mod.RawSetString("reverse", L.NewFunction(func(L *lua.LState) int {
		tblName := L.CheckString(1)
		val := L.CheckString(2)
		tbl, ok := store.getTable(tblName)
		if !ok {
			L.RaiseError("unknown lookup table '%s'", tblName)
			return 0
		}
		for k, v := range tbl {
			if v == val {
				L.Push(lua.LString(k))
				return 1
			}
		}
		if L.GetTop() >= 3 {
			L.Push(L.Get(3))
			return 1
		}
		L.Push(lua.LNil)
		return 1
	}))
	g.RawSetString("lookup", mod)
}

func installTemplateModule(L *lua.LState, g *lua.LTable, lim Limits) {
	mod := L.NewTable()
	mod.RawSetString("render", L.NewFunction(func(L *lua.LState) int {
		tmpl := L.CheckString(1)
		vars := L.OptTable(2, L.NewTable())
		out := renderTemplate(tmpl, vars)
		if len(out) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: template.render")
			return 0
		}
		L.Push(lua.LString(out))
		return 1
	}))
	g.RawSetString("template", mod)
}

func renderTemplate(tmpl string, vars *lua.LTable) string {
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
		if val, ok := lookupNestedVar(vars, strings.TrimSpace(key)); ok && val != "" {
			b.WriteString(val)
		} else {
			b.WriteString(defVal)
		}
		i = start + endRel + 1
	}
	return b.String()
}

func lookupNestedVar(tbl *lua.LTable, path string) (string, bool) {
	if tbl == nil || path == "" {
		return "", false
	}
	parts := strings.Split(path, ".")
	var cur lua.LValue = tbl
	for _, p := range parts {
		ct, ok := cur.(*lua.LTable)
		if !ok {
			return "", false
		}
		cur = ct.RawGetString(p)
		if cur == lua.LNil {
			return "", false
		}
	}
	return cur.String(), true
}

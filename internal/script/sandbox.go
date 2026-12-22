// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

func (e *Engine) newVM(comp *Compiled, lim Limits) *pooledVM {
	L := lua.NewState(lua.Options{
		SkipOpenLibs:    true,
		CallStackSize:   lim.CallStackSize,
		RegistrySize:    4096,
		RegistryMaxSize: lim.RegistryMaxSize,
	})

	// Open only safe standard libraries
	for _, lib := range []struct {
		name string
		fn   lua.LGFunction
	}{
		{lua.BaseLibName, lua.OpenBase},
		{lua.TabLibName, lua.OpenTable},
		{lua.StringLibName, lua.OpenString},
		{lua.MathLibName, lua.OpenMath},
		{lua.CoroutineLibName, lua.OpenCoroutine},
	} {
		L.Push(L.NewFunction(lib.fn))
		L.Push(lua.LString(lib.name))
		L.Call(1, 0)
	}

	// Remove forbidden base globals
	g := L.Get(lua.GlobalsIndex).(*lua.LTable)
	for _, forbidden := range []string{
		"os", "io", "debug", "package", "require", "module",
		"dofile", "loadfile", "load", "loadstring", "print",
	} {
		g.RawSetString(forbidden, lua.LNil)
	}
	// Stub collectgarbage cleanly so calls become harmless no-ops returning 0
	g.RawSetString("collectgarbage", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LNumber(0))
		return 1
	}))

	// Harden string methods & add bounded caps
	strTbl := g.RawGetString("string").(*lua.LTable)
	strTbl.RawSetString("dump", lua.LNil)
	wrapBoundedStringLib(L, strTbl, lim)

	tabTbl := g.RawGetString("table").(*lua.LTable)
	wrapBoundedTableLib(L, tabTbl, lim)

	// Protect string metatable so scripts cannot overwrite string.__index
	strMT := L.GetMetatable(lua.LString(""))
	if mtTbl, ok := strMT.(*lua.LTable); ok {
		mtTbl.RawSetString("__metatable", lua.LFalse)
		mtTbl.RawSetString("__newindex", L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("read-only string metatable")
			return 0
		}))
	}

	// Install custom Joy Connect standard library modules
	e.installModules(L, g, lim)

	vm := &pooledVM{
		L:         L,
		base:      L.NewTable(),
		loadedLib: make(map[string]lua.LValue),
	}

	// Require resolver scoped to vm + comp libraries
	vm.base.RawSetString("require", e.makeRequireFn(vm, comp, lim))

	// Copy allowed globals into frozen base table, freezing every stdlib/module table recursively
	allowedNames := []string{
		"_VERSION", "assert", "collectgarbage", "coroutine", "error",
		"getfenv", "getmetatable", "ipairs", "math", "next", "pairs",
		"pcall", "rawequal", "rawget", "rawset", "select", "setmetatable",
		"string", "table", "tonumber", "tostring", "type", "unpack", "xpcall",
		// Custom modules
		"json", "xml", "hl7", "convert", "time", "utf8",
		"base64", "hex", "hash", "uuid", "regexp", "lookup", "template",
	}
	for _, name := range allowedNames {
		val := g.RawGetString(name)
		if tbl, ok := val.(*lua.LTable); ok {
			val = freezeTable(L, tbl)
		}
		vm.base.RawSetString(name, val)
	}
	if e.opts.ExtraBaseInstaller != nil {
		e.opts.ExtraBaseInstaller(L, vm.base)
	}
	vm.base = freezeTable(L, vm.base)
	return vm
}

func freezeTable(L *lua.LState, src *lua.LTable) *lua.LTable {
	proxy := L.NewTable()
	mt := L.NewTable()
	mt.RawSetString("__index", src)
	mt.RawSetString("__newindex", L.NewFunction(func(L *lua.LState) int {
		L.RaiseError("attempt to modify read-only table")
		return 0
	}))
	mt.RawSetString("__metatable", lua.LFalse)
	L.SetMetatable(proxy, mt)
	return proxy
}

func (e *Engine) newInvocationEnv(vm *pooledVM, _ *Compiled, _ Limits, _ *runState) *lua.LTable {
	L := vm.L
	env := L.NewTable()
	env.RawSetString("_G", env)
	mt := L.NewTable()
	mt.RawSetString("__index", vm.base)
	mt.RawSetString("__metatable", lua.LFalse)
	L.SetMetatable(env, mt)
	return env
}

func (e *Engine) makeRequireFn(vm *pooledVM, comp *Compiled, lim Limits) *lua.LFunction {
	var stack []string
	return vm.L.NewFunction(func(L *lua.LState) int {
		modName := L.CheckString(1)

		// Built-in modules accessible via require
		if v := vm.base.RawGetString(modName); v != lua.LNil {
			L.Push(v)
			return 1
		}
		if cached, ok := vm.loadedLib[modName]; ok {
			L.Push(cached)
			return 1
		}
		lp, ok := comp.libs[modName]
		if !ok {
			L.RaiseError("module '%s' not found", modName)
			return 0
		}
		for i, prev := range stack {
			if prev == modName {
				cycle := append(append([]string(nil), stack[i:]...), modName)
				L.RaiseError("circular require: %s", strings.Join(cycle, " -> "))
				return 0
			}
		}

		stack = append(stack, modName)
		defer func() { stack = stack[:len(stack)-1] }()

		libEnv := e.newInvocationEnv(vm, comp, lim, nil)
		fn := L.NewFunctionFromProto(lp)
		L.SetFEnv(fn, libEnv)
		L.Push(fn)
		L.Call(0, 1)
		ret := L.Get(-1)
		L.Pop(1)
		if ret == lua.LNil {
			ret = lua.LTrue
		}
		vm.loadedLib[modName] = ret
		L.Push(ret)
		return 1
	})
}

func wrapBoundedStringLib(L *lua.LState, strTbl *lua.LTable, lim Limits) {
	origRep := strTbl.RawGetString("rep")
	origFormat := strTbl.RawGetString("format")
	origFind := strTbl.RawGetString("find")
	origMatch := strTbl.RawGetString("match")
	origGmatch := strTbl.RawGetString("gmatch")
	origGsub := strTbl.RawGetString("gsub")

	strTbl.RawSetString("rep", L.NewFunction(func(L *lua.LState) int {
		s := L.CheckString(1)
		n := L.CheckInt(2)
		if n < 0 {
			n = 0
		}
		if int64(len(s))*int64(n) > int64(lim.MaxStringBytes) {
			L.RaiseError("limit exceeded: string length > %d bytes", lim.MaxStringBytes)
			return 0
		}
		L.Push(origRep)
		L.Push(lua.LString(s))
		L.Push(lua.LNumber(n))
		L.Call(2, 1)
		return 1
	}))

	strTbl.RawSetString("format", L.NewFunction(func(L *lua.LState) int {
		n := L.GetTop()
		L.Push(origFormat)
		for i := 1; i <= n; i++ {
			L.Push(L.Get(i))
		}
		L.Call(n, 1)
		res := L.Get(-1).String()
		if len(res) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: string length > %d bytes", lim.MaxStringBytes)
			return 0
		}
		return 1
	}))

	checkPat := func(subj, pat string) {
		if len(pat) > lim.MaxPatternBytes {
			L.RaiseError("limit exceeded: pattern exceeds %d bytes", lim.MaxPatternBytes)
		}
		if len(subj) > lim.MaxPatternSubject {
			L.RaiseError("limit exceeded: subject exceeds %d bytes", lim.MaxPatternSubject)
		}
		if hasNestedLuaQuantifier(pat) && len(subj) > 64 {
			L.RaiseError("limit exceeded: potentially catastrophic backtracking pattern")
		}
	}

	wrapMatchCall := func(orig lua.LValue) lua.LGFunction {
		return func(L *lua.LState) int {
			subj := L.CheckString(1)
			pat := L.CheckString(2)
			checkPat(subj, pat)
			n := L.GetTop()
			L.Push(orig)
			for i := 1; i <= n; i++ {
				L.Push(L.Get(i))
			}
			L.Call(n, lua.MultRet)
			return L.GetTop() - n
		}
	}
	strTbl.RawSetString("find", L.NewFunction(wrapMatchCall(origFind)))
	strTbl.RawSetString("match", L.NewFunction(wrapMatchCall(origMatch)))
	strTbl.RawSetString("gmatch", L.NewFunction(wrapMatchCall(origGmatch)))
	strTbl.RawSetString("gsub", L.NewFunction(func(L *lua.LState) int {
		subj := L.CheckString(1)
		pat := L.CheckString(2)
		checkPat(subj, pat)
		n := L.GetTop()
		L.Push(origGsub)
		for i := 1; i <= n; i++ {
			L.Push(L.Get(i))
		}
		L.Call(n, 2)
		res := L.Get(-2).String()
		if len(res) > lim.MaxStringBytes {
			L.RaiseError("limit exceeded: string length > %d bytes", lim.MaxStringBytes)
			return 0
		}
		return 2
	}))
}

var nestedQuantRe = regexp.MustCompile(`\([^)]*[*+-][^)]*\)[*+]`)

func hasNestedLuaQuantifier(pat string) bool {
	return nestedQuantRe.MatchString(pat)
}

func wrapBoundedTableLib(L *lua.LState, tabTbl *lua.LTable, lim Limits) {
	origConcat := tabTbl.RawGetString("concat")
	tabTbl.RawSetString("concat", L.NewFunction(func(L *lua.LState) int {
		tbl := L.CheckTable(1)
		sep := L.OptString(2, "")
		start := L.OptInt(3, 1)
		end := L.OptInt(4, tbl.Len())
		if end >= start {
			var total int64
			sepLen := int64(len(sep))
			for i := start; i <= end; i++ {
				v := tbl.RawGetInt(i)
				if v.Type() == lua.LTString {
					total += int64(len(v.String()))
				} else if v.Type() == lua.LTNumber {
					total += 32
				}
				if i > start {
					total += sepLen
				}
				if total > int64(lim.MaxStringBytes) {
					L.RaiseError("limit exceeded: table.concat > %d bytes", lim.MaxStringBytes)
					return 0
				}
			}
		}
		n := L.GetTop()
		L.Push(origConcat)
		for i := 1; i <= n; i++ {
			L.Push(L.Get(i))
		}
		L.Call(n, 1)
		return 1
	}))
}

func (e *Engine) classifyLuaErr(scriptName string, err error) *Error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: "script execution timed out", Cause: err}
	}
	if errors.Is(err, context.Canceled) {
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: "script execution cancelled", Cause: err}
	}
	msg := err.Error()
	line := extractLuaLine(msg)

	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "context deadline exceeded"):
		return &Error{Kind: ErrTimeout, Script: scriptName, Line: line, Message: "script execution timed out", Cause: err}
	case strings.Contains(lower, "stack overflow") || strings.Contains(lower, "limit exceeded") || strings.Contains(lower, "registry overflow"):
		return &Error{Kind: ErrLimit, Script: scriptName, Line: line, Message: msg, Cause: err}
	case strings.Contains(lower, "parse error") || strings.Contains(lower, "syntax error"):
		return &Error{Kind: ErrSyntax, Script: scriptName, Line: line, Message: msg, Cause: err}
	default:
		return &Error{Kind: ErrRuntime, Script: scriptName, Line: line, Message: msg, Trace: msg, Cause: err}
	}
}

var lineNumRe = regexp.MustCompile(`:(\d+):`)

func extractLuaLine(msg string) int {
	m := lineNumRe.FindStringSubmatch(msg)
	if len(m) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

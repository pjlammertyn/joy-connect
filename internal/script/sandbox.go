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
		"getfenv", "setfenv", "gcinfo", "newproxy",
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

	// Track all frozen proxy tables so rawset cannot poison pooled VM state
	frozen := make(map[*lua.LTable]bool)
	origRawset := g.RawGetString("rawset")
	g.RawSetString("rawset", L.NewFunction(func(L *lua.LState) int {
		tbl := L.CheckTable(1)
		if frozen[tbl] {
			L.RaiseError("attempt to modify read-only table")
			return 0
		}
		L.Push(origRawset)
		L.Push(tbl)
		L.Push(L.Get(2))
		L.Push(L.Get(3))
		L.Call(3, 1)
		return 1
	}))

	// Require resolver scoped to vm + comp libraries
	vm.base.RawSetString("require", e.makeRequireFn(vm, comp, lim))

	// Copy allowed globals into base table, then recursively freeze everything including ExtraBaseInstaller
	allowedNames := []string{
		"_VERSION", "assert", "collectgarbage", "coroutine", "error",
		"getmetatable", "ipairs", "math", "next", "pairs",
		"pcall", "rawequal", "rawget", "rawset", "select", "setmetatable",
		"string", "table", "tonumber", "tostring", "type", "unpack", "xpcall",
		// Custom modules
		"json", "xml", "hl7", "convert", "time", "utf8",
		"base64", "hex", "hash", "uuid", "regexp", "lookup", "template",
	}
	for _, name := range allowedNames {
		vm.base.RawSetString(name, g.RawGetString(name))
	}
	if e.opts.ExtraBaseInstaller != nil {
		e.opts.ExtraBaseInstaller(L, vm.base)
	}
	seen := make(map[*lua.LTable]*lua.LTable)
	vm.base = freezeTableRecursive(L, vm.base, seen, frozen)
	return vm
}

func freezeTable(L *lua.LState, src *lua.LTable) *lua.LTable {
	return freezeTableRecursive(L, src, make(map[*lua.LTable]*lua.LTable), make(map[*lua.LTable]bool))
}

func freezeTableRecursive(L *lua.LState, src *lua.LTable, seen map[*lua.LTable]*lua.LTable, frozen map[*lua.LTable]bool) *lua.LTable {
	if existing, ok := seen[src]; ok {
		return existing
	}
	if frozen[src] {
		return src
	}
	backing := L.NewTable()
	proxy := L.NewTable()
	seen[src] = proxy
	frozen[proxy] = true

	src.ForEach(func(k, v lua.LValue) {
		fk := k
		if kt, ok := k.(*lua.LTable); ok {
			fk = freezeTableRecursive(L, kt, seen, frozen)
		}
		fv := v
		if vt, ok := v.(*lua.LTable); ok {
			fv = freezeTableRecursive(L, vt, seen, frozen)
		}
		backing.RawSet(fk, fv)
	})

	mt := L.NewTable()
	mt.RawSetString("__index", backing)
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
		if v := L.GetField(vm.base, modName); v != lua.LNil {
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

type luaPatAtom struct {
	token string // ".", "%a", "a", "[...]", etc.
	quant byte   // 0, '*', '+', '-', '?'
}

func hasNestedLuaQuantifier(pat string) bool {
	if nestedQuantRe.MatchString(pat) {
		return true
	}
	atoms := parseLuaPatternAtoms(pat)
	unboundedByToken := make(map[string]int)
	totalWildcard := 0
	for i, a := range atoms {
		unbounded := a.quant == '*' || a.quant == '+' || a.quant == '-'
		if !unbounded {
			continue
		}
		if a.token == "." {
			totalWildcard++
			if totalWildcard >= 3 {
				return true
			}
		} else {
			unboundedByToken[a.token]++
			if unboundedByToken[a.token] >= 3 {
				return true
			}
		}
		if i > 0 {
			prev := atoms[i-1]
			prevUnbounded := prev.quant == '*' || prev.quant == '+' || prev.quant == '-'
			if prevUnbounded && luaAtomsOverlap(prev.token, a.token) {
				return true
			}
		}
	}
	return false
}

func parseLuaPatternAtoms(pat string) []luaPatAtom {
	var atoms []luaPatAtom
	for i := 0; i < len(pat); {
		var tok string
		switch pat[i] {
		case '%':
			if i+1 < len(pat) {
				tok = pat[i : i+2]
				i += 2
			} else {
				tok = "%"
				i++
			}
		case '[':
			start := i
			i++
			if i < len(pat) && pat[i] == '^' {
				i++
			}
			if i < len(pat) && pat[i] == ']' {
				i++
			}
			for i < len(pat) && pat[i] != ']' {
				if pat[i] == '%' && i+1 < len(pat) {
					i += 2
					continue
				}
				i++
			}
			if i < len(pat) {
				i++ // closing ']'
			}
			tok = pat[start:i]
		case '(', ')':
			i++
			continue
		default:
			tok = pat[i : i+1]
			i++
		}
		var q byte
		if i < len(pat) && (pat[i] == '*' || pat[i] == '+' || pat[i] == '-' || pat[i] == '?') {
			q = pat[i]
			i++
		}
		atoms = append(atoms, luaPatAtom{token: tok, quant: q})
	}
	return atoms
}

func luaAtomsOverlap(a, b string) bool {
	if a == "." || b == "." || a == b {
		return true
	}
	if strings.HasPrefix(a, "[") || strings.HasPrefix(b, "[") {
		return true
	}
	if strings.HasPrefix(a, "%") && strings.HasPrefix(b, "%") {
		return strings.EqualFold(a, b) || a == "%w" || b == "%w" || a == "%g" || b == "%g"
	}
	return false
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

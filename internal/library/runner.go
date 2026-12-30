// SPDX-License-Identifier: MPL-2.0

package library

import (
	"context"
	"fmt"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

// TestRunResult reports the outcome of running a library's offline unit test suite.
type TestRunResult struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Passed     bool   `json:"passed"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// TestRunOptions configures optional sandbox isolation and resource limits for RunLibraryTestsWithOptions.
type TestRunOptions struct {
	SandboxMode string
	MaxMemoryMB int
	Limits      script.Limits
}

// RunLibraryTests executes name@version's test_code offline against the stdlib, library graph, and optional mocks.
func RunLibraryTests(ctx context.Context, store *Store, name, version string, mocks map[string]any) (TestRunResult, error) {
	return RunLibraryTestsWithOptions(ctx, store, name, version, mocks, TestRunOptions{})
}

// RunLibraryTestsWithOptions executes name@version's test_code with explicit sandbox mode and limits.
func RunLibraryTestsWithOptions(ctx context.Context, store *Store, name, version string, mocks map[string]any, opts TestRunOptions) (TestRunResult, error) {
	if store == nil {
		return TestRunResult{}, errs.New(errs.KindValidation, "lib.nil_store", "library store must not be nil")
	}
	lv, err := store.Get(ctx, name, version)
	if err != nil {
		return TestRunResult{}, err
	}
	if strings.TrimSpace(lv.TestCode) == "" {
		return TestRunResult{Name: lv.Name, Version: lv.Version, Passed: true}, nil
	}

	libs := make(map[string]script.LibrarySource)
	for _, p := range StdPacks() {
		libs[p.Name] = script.LibrarySource{Name: p.Name, Version: p.Version, Language: "lua", Code: p.Code}
	}
	allPublished, err := store.List(ctx, "", false)
	if err == nil {
		for _, item := range allPublished {
			if _, exists := libs[item.Name]; !exists {
				libs[item.Name] = script.LibrarySource{Name: item.Name, Version: item.Version, Language: item.Language, Code: item.Code}
			}
		}
	}
	libs[lv.Name] = script.LibrarySource{Name: lv.Name, Version: lv.Version, Language: lv.Language, Code: lv.Code}

	isJS := script.NormalizeLanguage(lv.Language) == script.LangJS

	eng := script.NewEngine(script.EngineOptions{
		SandboxMode: opts.SandboxMode,
		MaxMemoryMB: opts.MaxMemoryMB,
		Limits:      opts.Limits,
		ExtraBaseInstaller: func(L *lua.LState, base *lua.LTable) {
			if mocks == nil {
				return
			}
			mTbl := anyToLua(L, mocks)
			base.RawSetString("mocks", mTbl)
			for k, v := range mocks {
				if tbl, ok := v.(map[string]any); ok {
					base.RawSetString(k, anyToLua(L, tbl))
				}
			}
		},
		ExtraJSInstaller: func(setGlobal func(name string, val any)) {
			setGlobal("assert", script.JSFunc(func(args ...any) (any, error) {
				var cond any
				if len(args) > 0 {
					cond = args[0]
				}
				if !isJSTruthy(cond) {
					msg := "assertion failed"
					if len(args) > 1 && args[1] != nil {
						msg = fmt.Sprint(args[1])
					}
					return nil, fmt.Errorf("%s", msg)
				}
				return cond, nil
			}))
			if mocks == nil {
				return
			}
			setGlobal("mocks", mocks)
			for k, v := range mocks {
				if tbl, ok := v.(map[string]any); ok {
					setGlobal(k, tbl)
				}
			}
		},
	})
	defer func() { _ = eng.Close() }()

	wrappedCode := fmt.Sprintf("function transform(msg, ctx)\n%s\nreturn msg\nend\n", lv.TestCode)
	srcLang := script.LangLua
	if isJS {
		wrappedCode = fmt.Sprintf("function transform(msg, ctx) {\n%s\nreturn msg;\n}\n", lv.TestCode)
		srcLang = script.LangJS
	}
	comp, err := eng.Compile(ctx, script.Source{
		ID:        "libtest:" + lv.Name,
		Name:      lv.Name + "_test",
		Version:   lv.Version,
		Kind:      script.KindTransformer,
		Language:  srcLang,
		Code:      wrappedCode,
		Libraries: libs,
	})
	if err != nil {
		return TestRunResult{
			Name:    lv.Name,
			Version: lv.Version,
			Passed:  false,
			Error:   err.Error(),
		}, nil
	}
	defer comp.Close()

	start := time.Now()
	_, runErr := eng.Run(ctx, comp, script.Input{
		FlowID:    "_libtest",
		RawString: "",
	})
	durMs := time.Since(start).Milliseconds()
	if runErr != nil {
		return TestRunResult{
			Name:       lv.Name,
			Version:    lv.Version,
			Passed:     false,
			DurationMs: durMs,
			Error:      runErr.Error(),
		}, nil
	}
	return TestRunResult{
		Name:       lv.Name,
		Version:    lv.Version,
		Passed:     true,
		DurationMs: durMs,
	}, nil
}

func isJSTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0 && x == x
	case string:
		return x != ""
	default:
		return true
	}
}

func anyToLua(L *lua.LState, v any) lua.LValue {
	switch x := v.(type) {
	case nil:
		return lua.LNil
	case bool:
		return lua.LBool(x)
	case int:
		return lua.LNumber(x)
	case int64:
		return lua.LNumber(x)
	case float64:
		return lua.LNumber(x)
	case string:
		return lua.LString(x)
	case []any:
		t := L.NewTable()
		for i, item := range x {
			t.RawSetInt(i+1, anyToLua(L, item))
		}
		return t
	case map[string]any:
		t := L.NewTable()
		for k, val := range x {
			t.RawSetString(k, anyToLua(L, val))
		}
		return t
	default:
		return lua.LString(fmt.Sprint(x))
	}
}

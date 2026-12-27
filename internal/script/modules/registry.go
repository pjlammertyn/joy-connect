// SPDX-License-Identifier: MPL-2.0

// Package modules implements Joy Connect's extended Lua standard library (pure, database, external, and state modules).
package modules

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// CallContext configures per-invocation grant and budget context via script.Input.ExtContext.
type CallContext struct {
	FlowID    string
	Connector bool // true for connector scripts (1000 calls / 60s), false for hot-path transforms (20 calls / 4s)
	DryRun    bool // true disables live external modules and isolates kv/blob in memory
	Context   context.Context
	OnAttach  func(ref blob.Ref)
	OnCleanup func(fn func()) // optional cleanup hook registered per invocation (e.g. closing DB handles)
}

// CallBudget tracks and bounds external calls made during a single Lua script invocation.
type CallBudget struct {
	mu       sync.Mutex
	maxCalls int
	calls    int
	deadline time.Time
}

// NewCallBudget creates a call/time budget for hot-path or connector script contexts.
func NewCallBudget(connector bool, clk clock.Clock) *CallBudget {
	maxCalls := 20
	dur := 4 * time.Second
	if connector {
		maxCalls = 1000
		dur = 60 * time.Second
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &CallBudget{
		maxCalls: maxCalls,
		deadline: clk.Now().Add(dur),
	}
}

// Reserve increments the external call counter and enforces call/time caps.
func (b *CallBudget) Reserve(clk clock.Clock) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if clk == nil {
		clk = clock.Real()
	}
	if clk.Now().After(b.deadline) {
		return errs.New(errs.KindBusy, "luastd.budget_timeout", "external call time budget exceeded")
	}
	if b.calls >= b.maxCalls {
		return errs.New(errs.KindRateLimited, "luastd.budget_calls", "external call count budget exceeded")
	}
	b.calls++
	return nil
}

// ExtraInstaller injects an extension module (e.g. fhir, dicom) into an invocation environment.
type ExtraInstaller func(L *lua.LState, env *lua.LTable, flowID string, budget *CallBudget)

// Dependencies wires storage, connection grants, secrets, and injectable test transports into Lua modules.
type Dependencies struct {
	Blobs          *blob.Store
	Connections    *connections.Store
	DB             *sqlite.Store
	SecretResolver func(ctx context.Context, name string) (string, error)
	Clock          clock.Clock
	HTTPTransport  http.RoundTripper
	SMTPDialer     func(ctx context.Context, addr string) (net.Conn, error)
	MetricSink     func(name, kind string, value float64, labels map[string]string)
	AlertSink      func(severity, code, message string)
	Limits         script.Limits
	Extra          map[string]ExtraInstaller
}

// Registry installs pure base modules and per-invocation grant/state modules onto a script.Engine.
type Registry struct {
	deps Dependencies
}

// NewRegistry builds a Registry from deps.
func NewRegistry(deps Dependencies) *Registry {
	if deps.Clock == nil {
		deps.Clock = clock.Real()
	}
	return &Registry{deps: deps}
}

func (r *Registry) effectiveLimits() script.Limits {
	d := script.DefaultLimits()
	lim := r.deps.Limits
	if lim.MaxStringBytes <= 0 {
		lim.MaxStringBytes = d.MaxStringBytes
	}
	if lim.MaxTableElements <= 0 {
		lim.MaxTableElements = d.MaxTableElements
	}
	if lim.MaxMapValueBytes <= 0 {
		lim.MaxMapValueBytes = d.MaxMapValueBytes
	}
	return lim
}

// InstallBase installs stateless pure Lua modules into the frozen VM base table.
func (r *Registry) InstallBase(L *lua.LState, base *lua.LTable) {
	lim := r.effectiveLimits()
	installCSVModuleWithLimits(L, base, lim)
	installTextModuleWithLimits(L, base, lim)
	installValidateModule(L, base)
	installUtilModule(L, base)
	installCompressModule(L, base)
	installJWTModule(L, base)
	installResultModules(L, base)
}

// InstallInvocation installs grant-gated external modules, blob helpers, kv/metrics/alert, and any Extra modules.
func (r *Registry) InstallInvocation(L *lua.LState, env *lua.LTable, in script.Input) {
	var cc CallContext
	if ext, ok := in.ExtContext.(*CallContext); ok && ext != nil {
		cc = *ext
	} else if extVal, ok := in.ExtContext.(CallContext); ok {
		cc = extVal
	}
	if cc.FlowID == "" {
		cc.FlowID = in.FlowID
	}
	if in.DryRun {
		cc.DryRun = true
	}
	if cc.OnCleanup == nil && in.Cleanup != nil {
		cc.OnCleanup = in.Cleanup.Add
	}
	if cc.Context == nil {
		if lc := L.Context(); lc != nil {
			cc.Context = lc
		} else {
			cc.Context = context.Background()
		}
	} else if lc := L.Context(); lc != nil && lc != cc.Context {
		var cancel context.CancelFunc
		if dl, ok := lc.Deadline(); ok {
			cc.Context, cancel = context.WithDeadline(cc.Context, dl)
		} else {
			cc.Context, cancel = context.WithCancel(cc.Context)
		}
		stopAfter := context.AfterFunc(lc, cancel)
		if cc.OnCleanup != nil {
			cc.OnCleanup(func() {
				stopAfter()
				cancel()
			})
		}
	}
	if cc.DryRun {
		r.installEphemeralBlobModule(L, env, cc)
		r.installEphemeralKVModule(L, env)
		for _, name := range []string{"db", "http", "soap", "graphql", "mail", "file", "fhir", "dicom"} {
			installDryRunStubModule(L, env, name)
		}
		for name := range r.deps.Extra {
			installDryRunStubModule(L, env, name)
		}
		r.installMetricsAndAlert(L, env)
		return
	}

	budget := NewCallBudget(cc.Connector, r.deps.Clock)

	r.installBlobModule(L, env, cc)
	r.installDBModule(L, env, cc, budget)
	r.installHTTPModules(L, env, cc, budget)
	r.installMailModule(L, env, cc, budget)
	r.installFileModule(L, env, cc, budget)
	r.installKVModule(L, env, cc)
	r.installMetricsAndAlert(L, env)

	for _, installer := range r.deps.Extra {
		if installer != nil {
			installer(L, env, cc.FlowID, budget)
		}
	}
}

func installDryRunStubModule(L *lua.LState, env *lua.LTable, name string) {
	mod := L.NewTable()
	mt := L.NewTable()
	mt.RawSetString("__metatable", lua.LFalse)
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		method := L.OptString(2, "")
		L.Push(L.NewFunction(func(L *lua.LState) int {
			L.Push(lua.LNil)
			if method != "" {
				L.Push(lua.LString(name + "." + method + " is disabled in dry-run mode"))
			} else {
				L.Push(lua.LString(name + " module is disabled in dry-run mode"))
			}
			return 2
		}))
		return 1
	}))
	L.SetMetatable(mod, mt)
	env.RawSetString(name, mod)
}

func (r *Registry) resolveSecretRef(ctx context.Context, raw string) (string, error) {
	if r.deps.SecretResolver == nil {
		return raw, nil
	}
	if len(raw) > 9 && raw[:9] == "${secret:" && raw[len(raw)-1] == '}' {
		return r.deps.SecretResolver(ctx, raw[9:len(raw)-1])
	}
	if len(raw) > 7 && raw[:7] == "secret:" {
		return r.deps.SecretResolver(ctx, raw[7:])
	}
	return raw, nil
}

func luaToGo(L *lua.LState, v lua.LValue, depth int) any {
	if depth > 32 || v == nil || v == lua.LNil {
		return nil
	}
	switch x := v.(type) {
	case lua.LBool:
		return bool(x)
	case lua.LNumber:
		return float64(x)
	case lua.LString:
		return string(x)
	case *lua.LTable:
		maxN := x.MaxN()
		hasStrKey := false
		x.ForEach(func(k, _ lua.LValue) {
			if k.Type() != lua.LTNumber {
				hasStrKey = true
			}
		})
		if !hasStrKey && maxN > 0 {
			arr := make([]any, 0, maxN)
			for i := 1; i <= maxN; i++ {
				arr = append(arr, luaToGo(L, x.RawGetInt(i), depth+1))
			}
			return arr
		}
		m := make(map[string]any)
		x.ForEach(func(k, val lua.LValue) {
			m[k.String()] = luaToGo(L, val, depth+1)
		})
		return m
	default:
		return v.String()
	}
}

func goToLua(L *lua.LState, v any) lua.LValue {
	switch x := v.(type) {
	case nil:
		return lua.LNil
	case bool:
		return lua.LBool(x)
	case int:
		return lua.LNumber(x)
	case int32:
		return lua.LNumber(x)
	case int64:
		return lua.LNumber(x)
	case float32:
		return lua.LNumber(x)
	case float64:
		return lua.LNumber(x)
	case string:
		return lua.LString(x)
	case []byte:
		return lua.LString(x)
	case []any:
		t := L.NewTable()
		for i, item := range x {
			t.RawSetInt(i+1, goToLua(L, item))
		}
		return t
	case []string:
		t := L.NewTable()
		for i, item := range x {
			t.RawSetInt(i+1, lua.LString(item))
		}
		return t
	case map[string]any:
		t := L.NewTable()
		for k, val := range x {
			t.RawSetString(k, goToLua(L, val))
		}
		return t
	case map[string]string:
		t := L.NewTable()
		for k, val := range x {
			t.RawSetString(k, lua.LString(val))
		}
		return t
	default:
		return lua.LString(lua.LVAsString(lua.LString("")))
	}
}

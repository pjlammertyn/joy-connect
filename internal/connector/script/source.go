// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
)

const (
	minPollIntervalMs = 10
	maxPollIntervalMs = 3600000
)

// PollResult reports emitted message count and optional Lua-requested next poll interval.
type PollResult struct {
	Emitted      int
	NextInterval time.Duration
}

// EmittedMessage represents a single payload emitted by a script source poll(ctx) call.
type EmittedMessage struct {
	Payload []byte
	Meta    map[string]string
}

// EmitFunc processes an emitted payload cleanly before checkpoint persistence.
type EmitFunc func(ctx context.Context, msg EmittedMessage) error

// Source executes `function poll(ctx)` scripts with durable checkpoints.
type Source struct {
	flowID      string
	nodeID      string
	checkpoints *CheckpointStore
	registry    *modules.Registry
	sandboxMode string
	maxMemoryMB int
	limits      script.Limits
	language    string
	libraries   map[string]script.LibrarySource
}

// NewSource constructs a script Source connector.
func NewSource(flowID, nodeID string, cp *CheckpointStore, reg *modules.Registry) *Source {
	return &Source{
		flowID:      flowID,
		nodeID:      nodeID,
		checkpoints: cp,
		registry:    reg,
	}
}

// SetSandboxOptions configures optional sandbox mode, memory cap, and execution limits.
func (s *Source) SetSandboxOptions(mode string, maxMemoryMB int, limits script.Limits) {
	s.sandboxMode = mode
	s.maxMemoryMB = maxMemoryMB
	s.limits = limits
}

// SetLanguage configures the script language ("lua" or "js") for this source connector.
func (s *Source) SetLanguage(lang string) {
	s.language = lang
}

// SetLibraries attaches published libraries for `require(...)`.
func (s *Source) SetLibraries(libs map[string]script.LibrarySource) {
	s.libraries = libs
}

// PollOnce runs code's `poll(ctx)` entry point, delivers emitted messages, and saves committed cursor.
func (s *Source) PollOnce(ctx context.Context, code string, emit EmitFunc) (int, error) {
	res, err := s.PollOnceWithMeta(ctx, code, emit)
	return res.Emitted, err
}

// PollOnceWithMeta runs code's `poll(ctx)` entry point, delivers emitted messages, saves committed cursor,
// and returns any Lua-requested next poll interval from `ctx.set_interval_ms(ms)` or `{ interval_ms = ms }`.
func (s *Source) PollOnceWithMeta(ctx context.Context, code string, emit EmitFunc) (PollResult, error) {
	if s.checkpoints == nil {
		return PollResult{}, errs.New(errs.KindValidation, "scriptconn.nil_checkpoints", "checkpoint store required")
	}
	cursor, err := s.checkpoints.Load(ctx, s.flowID, s.nodeID)
	if err != nil {
		return PollResult{}, err
	}

	var (
		emitted      []EmittedMessage
		committed    map[string]any
		hasCommit    bool
		nextInterval time.Duration
	)

	isJS := script.NormalizeLanguage(s.language) == script.LangJS
	clampInterval := func(ms int64) {
		if ms > 0 {
			if ms < minPollIntervalMs {
				ms = minPollIntervalMs
			} else if ms > maxPollIntervalMs {
				ms = maxPollIntervalMs
			}
			nextInterval = time.Duration(ms) * time.Millisecond
		}
	}

	eng := script.NewEngine(script.EngineOptions{
		SandboxMode: s.sandboxMode,
		MaxMemoryMB: s.maxMemoryMB,
		Limits:      s.limits,
		ExtraBaseInstaller: func(L *lua.LState, base *lua.LTable) {
			if s.registry != nil {
				s.registry.InstallBase(L, base)
			}
		},
		ExtraInvocationInstaller: func(L *lua.LState, env *lua.LTable, in script.Input) {
			if s.registry != nil {
				s.registry.InstallInvocation(L, env, in)
			}
			pctx := L.NewTable()
			pctx.RawSetString("flow_id", lua.LString(s.flowID))
			pctx.RawSetString("node_id", lua.LString(s.nodeID))
			pctx.RawSetString("cursor", goMapToLua(L, cursor))
			pctx.RawSetString("emit", L.NewFunction(func(L *lua.LState) int {
				payload := L.CheckString(1)
				meta := map[string]string{}
				if L.GetTop() >= 2 && L.Get(2).Type() == lua.LTTable {
					L.CheckTable(2).ForEach(func(k, v lua.LValue) {
						meta[k.String()] = v.String()
					})
				}
				emitted = append(emitted, EmittedMessage{Payload: []byte(payload), Meta: meta})
				return 0
			}))
			pctx.RawSetString("commit", L.NewFunction(func(L *lua.LState) int {
				tbl := L.CheckTable(1)
				m, err := luaTableToMap(tbl, make(map[*lua.LTable]bool), 0)
				if err != nil {
					L.RaiseError("%v", err)
					return 0
				}
				committed = m
				hasCommit = true
				return 0
			}))
			pctx.RawSetString("set_interval_ms", L.NewFunction(func(L *lua.LState) int {
				ms := L.CheckNumber(1)
				clampInterval(int64(ms))
				return 0
			}))
			env.RawSetString("_poll_ctx", pctx)
		},
		ExtraJSInstaller: func(setGlobal func(name string, val any)) {
			cur := cursor
			if cur == nil {
				cur = map[string]any{}
			}
			setGlobal("_poll_ctx", map[string]any{
				"flow_id": s.flowID,
				"node_id": s.nodeID,
				"cursor":  cur,
				"emit": script.JSFunc(func(args ...any) (any, error) {
					if len(args) < 1 || args[0] == nil {
						return nil, fmt.Errorf("emit expects payload string")
					}
					payload := fmt.Sprint(args[0])
					meta := map[string]string{}
					if len(args) >= 2 && args[1] != nil {
						if mm, ok := args[1].(map[string]any); ok {
							for k, v := range mm {
								meta[k] = fmt.Sprint(v)
							}
						}
					}
					emitted = append(emitted, EmittedMessage{Payload: []byte(payload), Meta: meta})
					return nil, nil
				}),
				"commit": script.JSFunc(func(args ...any) (any, error) {
					if len(args) < 1 || args[0] == nil {
						return nil, fmt.Errorf("commit expects cursor object")
					}
					mm, ok := args[0].(map[string]any)
					if !ok {
						return nil, fmt.Errorf("commit expects cursor object")
					}
					cp, cErr := cloneCursorMap(mm, 0)
					if cErr != nil {
						return nil, cErr
					}
					committed = cp
					hasCommit = true
					return nil, nil
				}),
				"set_interval_ms": script.JSFunc(func(args ...any) (any, error) {
					if len(args) < 1 || args[0] == nil {
						return nil, nil
					}
					switch n := args[0].(type) {
					case int64:
						clampInterval(n)
					case float64:
						clampInterval(int64(n))
					case int:
						clampInterval(int64(n))
					}
					return nil, nil
				}),
			})
		},
	})
	defer func() { _ = eng.Close() }()

	srcLang := script.LangLua
	wrapped := code + "\nfunction transform(msg, ctx)\n  if type(poll) ~= 'function' then error('poll(ctx) function not defined') end\n  local res = poll(_poll_ctx)\n  if type(res) == 'table' and type(res.interval_ms) == 'number' then\n    _poll_ctx.set_interval_ms(res.interval_ms)\n  end\n  return msg\nend\n"
	if isJS {
		srcLang = script.LangJS
		wrapped = code + "\nfunction transform(msg, ctx) {\n  if (typeof poll !== 'function') { throw new Error('poll(ctx) function not defined'); }\n  var res = poll(_poll_ctx);\n  if (res && typeof res === 'object' && typeof res.interval_ms === 'number') {\n    _poll_ctx.set_interval_ms(res.interval_ms);\n  }\n  return msg;\n}\n"
	}
	comp, err := eng.Compile(ctx, script.Source{
		ID:        "script-src:" + s.flowID + ":" + s.nodeID,
		Name:      "script_source",
		Kind:      script.KindTransformer,
		Language:  srcLang,
		Code:      wrapped,
		Libraries: s.libraries,
	})
	if err != nil {
		return PollResult{}, err
	}
	defer comp.Close()

	_, runErr := eng.Run(ctx, comp, script.Input{
		FlowID:    s.flowID,
		RawString: "",
		ExtContext: &modules.CallContext{
			FlowID:    s.flowID,
			Connector: true,
			Context:   ctx,
		},
	})
	if runErr != nil {
		return PollResult{NextInterval: nextInterval}, runErr
	}

	if emit != nil {
		for _, m := range emitted {
			if err := emit(ctx, m); err != nil {
				return PollResult{NextInterval: nextInterval}, err
			}
		}
	}
	if hasCommit {
		if err := s.checkpoints.Save(ctx, s.flowID, s.nodeID, committed); err != nil {
			return PollResult{Emitted: len(emitted), NextInterval: nextInterval}, err
		}
	}
	return PollResult{Emitted: len(emitted), NextInterval: nextInterval}, nil
}

func goMapToLua(L *lua.LState, m map[string]any) *lua.LTable {
	t := L.NewTable()
	for k, v := range m {
		switch x := v.(type) {
		case string:
			t.RawSetString(k, lua.LString(x))
		case float64:
			t.RawSetString(k, lua.LNumber(x))
		case int:
			t.RawSetString(k, lua.LNumber(x))
		case int64:
			t.RawSetString(k, lua.LNumber(x))
		case bool:
			t.RawSetString(k, lua.LBool(x))
		case map[string]any:
			t.RawSetString(k, goMapToLua(L, x))
		default:
			if b, err := json.Marshal(x); err == nil {
				t.RawSetString(k, lua.LString(b))
			} else {
				t.RawSetString(k, lua.LString(fmt.Sprint(x)))
			}
		}
	}
	return t
}

const maxLuaTableDepth = 64

func cloneCursorMap(m map[string]any, depth int) (map[string]any, error) {
	if depth >= maxLuaTableDepth {
		return nil, fmt.Errorf("limit exceeded: cursor object nesting depth > %d", maxLuaTableDepth)
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			cloned, err := cloneCursorMap(sub, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = cloned
		} else {
			out[k] = v
		}
	}
	return out, nil
}

func luaTableToMap(t *lua.LTable, seen map[*lua.LTable]bool, depth int) (map[string]any, error) {
	if depth >= maxLuaTableDepth {
		return nil, fmt.Errorf("limit exceeded: cursor table nesting depth > %d", maxLuaTableDepth)
	}
	if seen[t] {
		return nil, fmt.Errorf("cycle detected in cursor table")
	}
	seen[t] = true
	defer delete(seen, t)

	out := make(map[string]any)
	var convErr error
	t.ForEach(func(k, v lua.LValue) {
		if convErr != nil {
			return
		}
		switch x := v.(type) {
		case lua.LBool:
			out[k.String()] = bool(x)
		case lua.LNumber:
			out[k.String()] = float64(x)
		case lua.LString:
			out[k.String()] = string(x)
		case *lua.LTable:
			sub, err := luaTableToMap(x, seen, depth+1)
			if err != nil {
				convErr = err
				return
			}
			out[k.String()] = sub
		}
	})
	if convErr != nil {
		return nil, convErr
	}
	return out, nil
}

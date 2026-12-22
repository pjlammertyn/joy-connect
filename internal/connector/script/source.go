// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"encoding/json"
	"fmt"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
)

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

// PollOnce runs code's `poll(ctx)` entry point, delivers emitted messages, and saves committed cursor.
func (s *Source) PollOnce(ctx context.Context, code string, emit EmitFunc) (int, error) {
	if s.checkpoints == nil {
		return 0, errs.New(errs.KindValidation, "scriptconn.nil_checkpoints", "checkpoint store required")
	}
	cursor, err := s.checkpoints.Load(ctx, s.flowID, s.nodeID)
	if err != nil {
		return 0, err
	}

	var (
		emitted   []EmittedMessage
		committed map[string]any
		hasCommit bool
	)

	eng := script.NewEngine(script.EngineOptions{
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
				committed = luaTableToMap(tbl)
				hasCommit = true
				return 0
			}))
			env.RawSetString("_poll_ctx", pctx)
		},
	})

	wrapped := code + "\nfunction transform(msg, ctx)\n  if type(poll) ~= 'function' then error('poll(ctx) function not defined') end\n  poll(_poll_ctx)\n  return msg\nend\n"
	comp, err := eng.Compile(ctx, script.Source{
		ID:   "script-src:" + s.flowID + ":" + s.nodeID,
		Name: "script_source",
		Kind: script.KindTransformer,
		Code: wrapped,
	})
	if err != nil {
		return 0, err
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
		return 0, runErr
	}

	if emit != nil {
		for _, m := range emitted {
			if err := emit(ctx, m); err != nil {
				return 0, err
			}
		}
	}
	if hasCommit {
		if err := s.checkpoints.Save(ctx, s.flowID, s.nodeID, committed); err != nil {
			return len(emitted), err
		}
	}
	return len(emitted), nil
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

func luaTableToMap(t *lua.LTable) map[string]any {
	out := make(map[string]any)
	t.ForEach(func(k, v lua.LValue) {
		switch x := v.(type) {
		case lua.LBool:
			out[k.String()] = bool(x)
		case lua.LNumber:
			out[k.String()] = float64(x)
		case lua.LString:
			out[k.String()] = string(x)
		case *lua.LTable:
			out[k.String()] = luaTableToMap(x)
		}
	})
	return out
}

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
)

// SendOutcome describes the destination execution result for a message.
type SendOutcome struct {
	Status   string `json:"status"` // "SENT" | "QUEUED" | "ERROR"
	Message  string `json:"message,omitempty"`
	Response string `json:"response,omitempty"`
}

// Destination executes `function send(msg, ctx)` custom Lua or JavaScript destination scripts.
type Destination struct {
	flowID      string
	registry    *modules.Registry
	sandboxMode string
	maxMemoryMB int
	limits      script.Limits
	language    string
	libraries   map[string]script.LibrarySource
}

// NewDestination creates a script Destination connector.
func NewDestination(flowID string, reg *modules.Registry) *Destination {
	return &Destination{flowID: flowID, registry: reg}
}

// SetSandboxOptions configures optional sandbox mode, memory cap, and execution limits.
func (d *Destination) SetSandboxOptions(mode string, maxMemoryMB int, limits script.Limits) {
	d.sandboxMode = mode
	d.maxMemoryMB = maxMemoryMB
	d.limits = limits
}

// SetLanguage configures the script language ("lua" or "js") for this destination connector.
func (d *Destination) SetLanguage(lang string) {
	d.language = lang
}

// SetLibraries attaches published libraries for `require(...)`.
func (d *Destination) SetLibraries(libs map[string]script.LibrarySource) {
	d.libraries = libs
}

// Send runs code's `send(msg, ctx)` with full connector budgets and returns SendOutcome.
func (d *Destination) Send(ctx context.Context, code string, payload []byte, sourceMap map[string]any) (SendOutcome, error) {
	var outcomeStatus, outcomeMsg, outcomeResp string
	isJS := script.NormalizeLanguage(d.language) == script.LangJS

	eng := script.NewEngine(script.EngineOptions{
		SandboxMode: d.sandboxMode,
		MaxMemoryMB: d.maxMemoryMB,
		Limits:      d.limits,
		ExtraBaseInstaller: func(L *lua.LState, base *lua.LTable) {
			if d.registry != nil {
				d.registry.InstallBase(L, base)
			}
		},
		ExtraInvocationInstaller: func(L *lua.LState, env *lua.LTable, in script.Input) {
			if d.registry != nil {
				d.registry.InstallInvocation(L, env, in)
			}
			env.RawSetString("_set_send_result", L.NewFunction(func(L *lua.LState) int {
				v := L.Get(1)
				if tbl, ok := v.(*lua.LTable); ok {
					if sv, ok := tbl.RawGetString("status").(lua.LString); ok {
						outcomeStatus = strings.ToUpper(string(sv))
					}
					if mv, ok := tbl.RawGetString("message").(lua.LString); ok {
						outcomeMsg = string(mv)
					}
					if rv, ok := tbl.RawGetString("response").(lua.LString); ok {
						outcomeResp = string(rv)
					} else if av, ok := tbl.RawGetString("ack").(lua.LString); ok {
						outcomeResp = string(av)
					}
				} else if sv, ok := v.(lua.LString); ok {
					outcomeStatus = strings.ToUpper(string(sv))
				} else if b, ok := v.(lua.LBool); ok && bool(b) {
					outcomeStatus = "SENT"
				}
				return 0
			}))
		},
		ExtraJSInstaller: func(setGlobal func(name string, val any)) {
			setGlobal("_set_send_result", script.JSFunc(func(args ...any) (any, error) {
				if len(args) < 1 || args[0] == nil {
					return nil, nil
				}
				switch v := args[0].(type) {
				case map[string]any:
					if sv, ok := v["status"].(string); ok {
						outcomeStatus = strings.ToUpper(sv)
					}
					if mv, ok := v["message"].(string); ok {
						outcomeMsg = mv
					}
					if rv, ok := v["response"].(string); ok {
						outcomeResp = rv
					} else if av, ok := v["ack"].(string); ok {
						outcomeResp = av
					}
				case string:
					outcomeStatus = strings.ToUpper(v)
				case bool:
					if v {
						outcomeStatus = "SENT"
					}
				}
				return nil, nil
			}))
		},
	})
	defer func() { _ = eng.Close() }()

	srcLang := script.LangLua
	wrapped := code + "\nfunction transform(msg, ctx)\n  if type(send) ~= 'function' then error('send(msg, ctx) function not defined') end\n  local res = send(msg, ctx)\n  _set_send_result(res)\n  return msg\nend\n"
	if isJS {
		srcLang = script.LangJS
		wrapped = code + "\nfunction transform(msg, ctx) {\n  if (typeof send !== 'function') { throw new Error('send(msg, ctx) function not defined'); }\n  var res = send(msg, ctx);\n  _set_send_result(res);\n  return msg;\n}\n"
	}
	comp, err := eng.Compile(ctx, script.Source{
		ID:        "script-dest:" + d.flowID,
		Name:      "script_dest",
		Kind:      script.KindTransformer,
		Language:  srcLang,
		Code:      wrapped,
		Libraries: d.libraries,
	})
	if err != nil {
		return SendOutcome{Status: "ERROR", Message: err.Error()}, err
	}
	defer comp.Close()

	_, runErr := eng.Run(ctx, comp, script.Input{
		FlowID:    d.flowID,
		Document:  payload,
		RawString: string(payload),
		SourceMap: sourceMap,
		ExtContext: &modules.CallContext{
			FlowID:    d.flowID,
			Connector: true,
			Context:   ctx,
		},
	})
	if runErr != nil {
		return SendOutcome{Status: "ERROR", Message: runErr.Error(), Response: outcomeResp}, runErr
	}
	if outcomeStatus == "" {
		outcomeStatus = "SENT"
	}
	return SendOutcome{Status: outcomeStatus, Message: outcomeMsg, Response: outcomeResp}, nil
}

//go:build wasip1 && wasm

// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json"
	"sync"
	"time"
	"unsafe"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

var (
	pinnedMu sync.Mutex
	pinned   = make(map[uint32][]byte)
)

func main() {}

//go:wasmexport jc_alloc
func jcAlloc(size uint32) uint32 {
	allocSize := size
	if allocSize == 0 {
		allocSize = 1
	}
	buf := make([]byte, allocSize)
	ptr := uint32(uintptr(unsafe.Pointer(&buf[0])))
	pinnedMu.Lock()
	pinned[ptr] = buf
	pinnedMu.Unlock()
	return ptr
}

//go:wasmexport jc_free
func jcFree(ptr uint32) {
	if ptr == 0 {
		return
	}
	pinnedMu.Lock()
	delete(pinned, ptr)
	pinnedMu.Unlock()
}

func pinBytes(b []byte) uint64 {
	ptr := jcAlloc(uint32(len(b)))
	if len(b) > 0 {
		pinnedMu.Lock()
		copy(pinned[ptr], b)
		pinnedMu.Unlock()
	}
	return (uint64(ptr) << 32) | uint64(len(b))
}

func readAndFreeHostPacked(packed uint64) []byte {
	ptr := uint32(packed >> 32)
	length := uint32(packed)
	if ptr == 0 {
		return nil
	}
	defer jcFree(ptr)
	if length == 0 {
		return nil
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), length)
	out := make([]byte, length)
	copy(out, raw)
	return out
}

//go:wasmimport jc_host host_call
func hostCallRaw(reqPtr, reqLen uint32) uint64

//go:wasmimport jc_host host_dbg_pause
func hostDbgPauseRaw(reqPtr, reqLen uint32) uint64

func callHostMap(req script.WireHostCallReq) script.WireHostCallResp {
	rawReq, _ := json.Marshal(req)
	reqPtr := uint32(0)
	if len(rawReq) > 0 {
		reqPtr = uint32(uintptr(unsafe.Pointer(&rawReq[0])))
	}
	packed := hostCallRaw(reqPtr, uint32(len(rawReq)))
	respBytes := readAndFreeHostPacked(packed)
	var resp script.WireHostCallResp
	if len(respBytes) > 0 {
		_ = json.Unmarshal(respBytes, &resp)
	}
	return resp
}

func callHostDbgPause(req script.WireDbgPauseReq) script.WireDbgPauseResp {
	rawReq, _ := json.Marshal(req)
	reqPtr := uint32(0)
	if len(rawReq) > 0 {
		reqPtr = uint32(uintptr(unsafe.Pointer(&rawReq[0])))
	}
	packed := hostDbgPauseRaw(reqPtr, uint32(len(rawReq)))
	respBytes := readAndFreeHostPacked(packed)
	var resp script.WireDbgPauseResp
	if len(respBytes) > 0 {
		_ = json.Unmarshal(respBytes, &resp)
	}
	return resp
}

type hostMapBackend struct {
	scope string
}

func (b *hostMapBackend) Get(key string) (any, bool) {
	resp := callHostMap(script.WireHostCallReq{Scope: b.scope, Op: "get", Key: key})
	return resp.Value, resp.Found
}

func (b *hostMapBackend) Set(key string, val any) error {
	resp := callHostMap(script.WireHostCallReq{Scope: b.scope, Op: "set", Key: key, Value: val})
	if resp.Error != "" {
		return &script.Error{Kind: script.ErrLimit, Message: resp.Error}
	}
	return nil
}

func (b *hostMapBackend) Delete(key string) {
	_ = callHostMap(script.WireHostCallReq{Scope: b.scope, Op: "delete", Key: key})
}

func (b *hostMapBackend) Has(key string) bool {
	resp := callHostMap(script.WireHostCallReq{Scope: b.scope, Op: "has", Key: key})
	return resp.Found
}

func (b *hostMapBackend) Keys() []string {
	resp := callHostMap(script.WireHostCallReq{Scope: b.scope, Op: "keys"})
	return resp.Keys
}

//go:wasmexport jc_run
func jcRun(reqPtr, reqLen uint32) uint64 {
	var rawReq []byte
	if reqPtr != 0 && reqLen > 0 {
		rawReq = unsafe.Slice((*byte)(unsafe.Pointer(uintptr(reqPtr))), reqLen)
	}
	var req script.WireRunRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		return marshalErrResp(err)
	}

	var clk clockwork.Clock
	if req.NowUnixNano > 0 {
		clk = clockwork.NewFakeClockAt(time.Unix(0, req.NowUnixNano).UTC())
	} else {
		clk = clockwork.NewRealClock()
	}

	lookups := script.NewLookupStore()
	if len(req.Lookups) > 0 {
		lookups.Swap(req.Lookups)
	}

	eng := script.NewEngine(script.EngineOptions{
		SandboxMode: "inprocess",
		Limits:      req.Limits,
		Clock:       clk,
		Lookups:     lookups,
	})
	defer func() { _ = eng.Close() }()

	doc, err := script.DecodeDocumentFromWire(req.DocType, req.DocRaw, req.Limits)
	if err != nil {
		return marshalErrResp(&script.Error{Kind: script.ErrRuntime, Script: req.Source.Name, Message: err.Error(), Cause: err})
	}

	in := script.Input{
		MessageID:         req.MessageID,
		ConnectorID:       req.ConnectorID,
		FlowID:            req.FlowID,
		FlowName:          req.FlowName,
		ConnectorName:     req.ConnectorName,
		InboundType:       req.InboundType,
		OutboundType:      req.OutboundType,
		Document:          doc,
		RawString:         req.RawString,
		RespStatus:        req.RespStatus,
		RespText:          req.RespText,
		AckCode:           req.AckCode,
		AckText:           req.AckText,
		SourceMap:         req.SourceMap,
		FlowMap:           req.FlowMap,
		ConnectorMap:      req.ConnectorMap,
		ResponseMap:       req.ResponseMap,
		ConfigMap:         req.ConfigMap,
		GlobalFlowBackend: &hostMapBackend{scope: "global_flow"},
		GlobalBackend:     &hostMapBackend{scope: "global"},
		DisableGlobalMap:  req.DisableGlobal,
		MetadataSchema:    req.MetaSchema,
		Limits:            &req.Limits,
	}
	if req.ReceivedAtNs > 0 {
		in.ReceivedAt = time.Unix(0, req.ReceivedAtNs).UTC()
	}

	var (
		out    script.Output
		runErr error
	)
	if req.Debug {
		ctrl := script.NewDebugController(req.Breakpoints, req.StopOnEntry, nil)
		ctrl.SetRemotePause(func(_ context.Context, snap script.DebugPauseSnapshot, evalFn func(string) script.EvalResult) script.DebugCommand {
			pauseResp := callHostDbgPause(script.WireDbgPauseReq{Snapshot: &snap})
			for pauseResp.Action == "eval" {
				res := evalFn(pauseResp.Expr)
				pauseResp = callHostDbgPause(script.WireDbgPauseReq{EvalResult: &res})
			}
			if pauseResp.HasBPs {
				ctrl.SetBreakpoints(pauseResp.Breakpoints)
			}
			if pauseResp.Command == "" {
				return script.CmdStop
			}
			return pauseResp.Command
		})
		out, runErr = eng.RunDebug(context.Background(), script.DebugRunRequest{
			Target:     req.DebugTarget,
			Source:     req.Source,
			Input:      in,
			Controller: ctrl,
		})
	} else {
		comp, cErr := eng.Compile(context.Background(), req.Source)
		if cErr != nil {
			return marshalErrResp(cErr)
		}
		out, runErr = eng.Run(context.Background(), comp, in)
	}

	if runErr != nil {
		return marshalErrResp(runErr)
	}

	resp := script.WireRunResponse{
		Accepted:       out.Accepted,
		RawOutput:      out.RawOutput,
		RawString:      out.RawString,
		HasRawString:   out.HasRawString,
		ResponseStatus: out.ResponseStatus,
		Metadata:       out.Metadata,
		FlowMap:        out.FlowMap,
		ConnectorMap:   out.ConnectorMap,
	}
	if out.Document != nil {
		if d, ok := out.Document.(datatype.Document); ok {
			resp.DocType = d.Type()
		}
	}
	for _, l := range out.Logs {
		resp.Logs = append(resp.Logs, script.WireLogEntry{
			Level:   l.Level,
			Message: l.Message,
			TimeNs:  l.Time.UTC().UnixNano(),
		})
	}
	b, _ := json.Marshal(resp)
	return pinBytes(b)
}

func marshalErrResp(err error) uint64 {
	b, _ := json.Marshal(script.WireRunResponse{
		Error: script.ToWireError(err),
	})
	return pinBytes(b)
}

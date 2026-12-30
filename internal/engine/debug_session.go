// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

// DebugEventCallback receives real-time lifecycle & pause transitions for private SSE delivery.
type DebugEventCallback func(sessionID, flowID, ownerID, eventType string, view DebugSessionView)

// SimulatedOutputResponse supplies synthetic output connector responses during DAG simulation.
type SimulatedOutputResponse struct {
	Status string `json:"status,omitempty"` // defaults to "AA"
	Text   string `json:"text,omitempty"`
	Body   string `json:"body,omitempty"`
}

// StartDebugSessionRequest configures an interactive DAG Lua debugging simulation (`SPEC.md` §5.7).
type StartDebugSessionRequest struct {
	FlowID             string                             `json:"flow_id,omitempty"`
	OwnerID            string                             `json:"-"`
	DraftSpec          *flows.Definition                  `json:"spec,omitempty"`
	InputNodeID        string                             `json:"input_node_id,omitempty"`
	InboundType        string                             `json:"inbound_type,omitempty"`
	Payload            string                             `json:"payload"`
	SourceMap          map[string]string                  `json:"source_map,omitempty"`
	FlowMap            map[string]any                     `json:"flow_map,omitempty"`
	Breakpoints        []script.BreakpointTarget          `json:"breakpoints,omitempty"`
	StopOnEntry        bool                               `json:"stop_on_entry,omitempty"`
	SimulatedResponses map[string]SimulatedOutputResponse `json:"simulated_responses,omitempty"`
}

// DebugNodeTrace records execution status and preview output for each DAG node/hook touched in simulation.
type DebugNodeTrace struct {
	NodeID        string            `json:"node_id"`
	NodeName      string            `json:"node_name,omitempty"`
	NodeKind      string            `json:"node_kind"`
	Role          string            `json:"role"`
	Status        string            `json:"status"`
	OutputPreview string            `json:"output_preview,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
	Error         string            `json:"error,omitempty"`
}

// DebugSessionView is the API/SSE representation of a live or completed DAG debug session.
type DebugSessionView struct {
	ID           string                     `json:"id"`
	FlowID       string                     `json:"flow_id"`
	OwnerID      string                     `json:"-"`
	State        string                     `json:"state"` // "running" | "paused" | "completed" | "error" | "stopped"
	InputNodeID  string                     `json:"input_node_id"`
	Paused       *script.DebugPauseSnapshot `json:"paused,omitempty"`
	Trace        []DebugNodeTrace           `json:"trace,omitempty"`
	Breakpoints  []script.BreakpointTarget  `json:"breakpoints"`
	FinalOutputs map[string]string          `json:"final_outputs,omitempty"`
	Error        string                     `json:"error,omitempty"`
	CreatedAt    time.Time                  `json:"created_at"`
	UpdatedAt    time.Time                  `json:"updated_at"`
}

type debugSession struct {
	mgr       *Manager
	id        string
	flowID    string
	ownerID   string
	ctrl      *script.DebugController
	cancel    context.CancelFunc
	idleTimer *time.Timer

	mu       sync.Mutex
	view     DebugSessionView
	notifyCh chan struct{}
}

// SetDebugEventHandler registers a callback invoked on debug.paused/resumed/completed/error/stopped transitions.
func (m *Manager) SetDebugEventHandler(cb DebugEventCallback) {
	m.debugMu.Lock()
	m.debugEventCb = cb
	m.debugMu.Unlock()
}

func (m *Manager) emitDebugEvent(sess *debugSession, eventType string) {
	m.debugMu.Lock()
	cb := m.debugEventCb
	m.debugMu.Unlock()
	if cb == nil {
		return
	}
	view := sess.snapshot()
	cb(sess.id, sess.flowID, sess.ownerID, eventType, view)
}

func (s *debugSession) snapshot() DebugSessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.view
	if s.view.Breakpoints != nil {
		cp.Breakpoints = append([]script.BreakpointTarget(nil), s.view.Breakpoints...)
	} else {
		cp.Breakpoints = []script.BreakpointTarget{}
	}
	if s.view.Trace != nil {
		cp.Trace = make([]DebugNodeTrace, len(s.view.Trace))
		for i, tr := range s.view.Trace {
			tr.Metadata = cloneStrMap(tr.Metadata)
			cp.Trace[i] = tr
		}
	}
	if s.view.FinalOutputs != nil {
		cp.FinalOutputs = cloneStrMap(s.view.FinalOutputs)
	}
	if s.view.Paused != nil {
		p := *s.view.Paused
		p.CallStack = append([]script.DebugStackFrame(nil), s.view.Paused.CallStack...)
		p.Locals = append([]script.DebugVariable(nil), s.view.Paused.Locals...)
		p.Upvalues = append([]script.DebugVariable(nil), s.view.Paused.Upvalues...)
		p.Logs = append([]script.LogEntry(nil), s.view.Paused.Logs...)
		p.FlowMap = cloneAnyMap(s.view.Paused.FlowMap)
		p.NodeMap = cloneAnyMap(s.view.Paused.NodeMap)
		p.Metadata = cloneAnyMap(s.view.Paused.Metadata)
		cp.Paused = &p
	}
	return cp
}

func (s *debugSession) resetIdleTimer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idleTimer != nil {
		s.idleTimer.Reset(s.mgr.debugIdleTimeout)
	}
}

func (s *debugSession) signalStateLocked() {
	if s.notifyCh != nil {
		close(s.notifyCh)
		s.notifyCh = make(chan struct{})
	}
}

func (s *debugSession) waitStateChange(timeout time.Duration) DebugSessionView {
	s.mu.Lock()
	st := s.view.State
	ch := s.notifyCh
	s.mu.Unlock()
	if st != "running" || ch == nil {
		return s.snapshot()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
	return s.snapshot()
}

func (s *debugSession) setPaused(snap script.DebugPauseSnapshot) {
	s.mu.Lock()
	s.view.State = "paused"
	s.view.Paused = &snap
	s.view.UpdatedAt = s.mgr.clk.Now().UTC()
	if s.idleTimer != nil {
		s.idleTimer.Reset(s.mgr.debugIdleTimeout)
	}
	s.signalStateLocked()
	s.mu.Unlock()
	s.mgr.emitDebugEvent(s, "debug.paused")
}

func (s *debugSession) addTrace(tr DebugNodeTrace) {
	s.mu.Lock()
	s.view.Trace = append(s.view.Trace, tr)
	s.view.UpdatedAt = s.mgr.clk.Now().UTC()
	s.mu.Unlock()
}

func (s *debugSession) setTerminal(state, errMsg string, finals map[string]string) {
	s.mu.Lock()
	if s.view.State == "stopped" && state != "stopped" {
		s.mu.Unlock()
		return
	}
	s.view.State = state
	s.view.Paused = nil
	s.view.Error = errMsg
	if finals != nil {
		s.view.FinalOutputs = finals
	}
	s.view.UpdatedAt = s.mgr.clk.Now().UTC()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.signalStateLocked()
	s.mu.Unlock()
	s.mgr.emitDebugEvent(s, "debug."+state)
}

func (m *Manager) shutdownDebugSessions() {
	m.debugMu.Lock()
	list := make([]*debugSession, 0, len(m.debugSessions))
	for _, s := range m.debugSessions {
		list = append(list, s)
	}
	m.debugSessions = make(map[string]*debugSession)
	m.debugMu.Unlock()

	for _, s := range list {
		s.ctrl.Stop()
		if s.cancel != nil {
			s.cancel()
		}
		s.setTerminal("stopped", "", nil)
	}
}

func (m *Manager) countActiveDebugSessionsLocked() int {
	n := 0
	for _, s := range m.debugSessions {
		s.mu.Lock()
		st := s.view.State
		s.mu.Unlock()
		if st == "running" || st == "paused" {
			n++
		}
	}
	return n
}

// StartDebugSession launches an isolated dry-run DAG simulation with interactive Lua debugging.
func (m *Manager) StartDebugSession(ctx context.Context, req StartDebugSessionRequest) (DebugSessionView, error) {
	fl, err := m.flows.Get(ctx, req.FlowID)
	if err != nil {
		return DebugSessionView{}, err
	}
	def := fl.Definition
	flowName := fl.Name
	if req.DraftSpec != nil {
		def = *req.DraftSpec
	}

	if fe := flows.ValidateFlow(flowName, def, nil); len(fe) > 0 {
		return DebugSessionView{}, errs.Validation("flow definition contains validation errors", fe...)
	}

	var inputNode flows.Node
	foundInput := false
	nodeByID := make(map[string]flows.Node, len(def.Nodes))
	adj := make(map[string][]string)
	for _, n := range def.Nodes {
		if n.Enabled != nil && !*n.Enabled {
			continue
		}
		nodeByID[n.ID] = n
		if n.Kind == flows.NodeInput {
			if req.InputNodeID == "" && !foundInput {
				inputNode = n
				foundInput = true
			} else if req.InputNodeID != "" && n.ID == req.InputNodeID {
				inputNode = n
				foundInput = true
			}
		}
	}
	if !foundInput {
		if req.InputNodeID != "" {
			return DebugSessionView{}, errs.New(errs.KindNotFound, "input_node_not_found", fmt.Sprintf("input node %q not found in flow", req.InputNodeID))
		}
		return DebugSessionView{}, errs.New(errs.KindValidation, "no_input_node", "flow has no enabled input nodes")
	}
	edgeByKey := make(map[string]flows.Edge, len(def.Edges))
	for _, e := range def.Edges {
		if e.Enabled != nil && !*e.Enabled {
			continue
		}
		if _, ok1 := nodeByID[e.From]; ok1 {
			if _, ok2 := nodeByID[e.To]; ok2 {
				adj[e.From] = append(adj[e.From], e.To)
				edgeByKey[edgeScriptKey(e.From, e.To)] = e
			}
		}
	}

	_ = m.ReloadLookups(ctx)
	libs, _ := m.publishedLibraries(ctx)

	m.debugMu.Lock()
	if m.countActiveDebugSessionsLocked() >= m.debugMaxSessions {
		m.debugMu.Unlock()
		return DebugSessionView{}, errs.New(errs.KindBusy, "debug_sessions_limit", fmt.Sprintf("maximum concurrent debug sessions (%d) reached", m.debugMaxSessions))
	}
	sid := fmt.Sprintf("dbg-%d-%d", m.clk.Now().Unix(), m.debugSeq.Add(1))
	simCtx, cancel := context.WithCancel(context.Background())

	now := m.clk.Now().UTC()
	bps := append([]script.BreakpointTarget(nil), req.Breakpoints...)
	if bps == nil {
		bps = []script.BreakpointTarget{}
	}

	sess := &debugSession{
		mgr:      m,
		id:       sid,
		flowID:   fl.ID,
		ownerID:  req.OwnerID,
		cancel:   cancel,
		notifyCh: make(chan struct{}),
		view: DebugSessionView{
			ID:          sid,
			FlowID:      fl.ID,
			OwnerID:     req.OwnerID,
			State:       "running",
			InputNodeID: inputNode.ID,
			Breakpoints: bps,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	sess.ctrl = script.NewDebugController(req.Breakpoints, req.StopOnEntry, func(snap script.DebugPauseSnapshot) {
		sess.setPaused(snap)
	})
	sess.idleTimer = time.AfterFunc(m.debugIdleTimeout, func() {
		sess.ctrl.Stop()
		cancel()
		sess.setTerminal("stopped", "debug session expired after idle timeout", nil)
	})
	m.debugSessions[sid] = sess
	m.debugMu.Unlock()

	go m.runDebugDAG(simCtx, sess, fl.ID, flowName, def, nodeByID, edgeByKey, adj, inputNode, libs, req)

	return sess.waitStateChange(200 * time.Millisecond), nil
}

// GetDebugSession fetches the current state of an active or finished DAG debug session.
func (m *Manager) GetDebugSession(sid string) (DebugSessionView, error) {
	sess, err := m.lookupDebugSession(sid)
	if err != nil {
		return DebugSessionView{}, err
	}
	return sess.snapshot(), nil
}

// UpdateDebugBreakpoints updates breakpoints across all scripts in an active debug session.
func (m *Manager) UpdateDebugBreakpoints(sid string, bps []script.BreakpointTarget) (DebugSessionView, error) {
	sess, err := m.lookupDebugSession(sid)
	if err != nil {
		return DebugSessionView{}, err
	}
	sess.ctrl.SetBreakpoints(bps)
	sess.resetIdleTimer()
	sess.mu.Lock()
	if bps == nil {
		sess.view.Breakpoints = []script.BreakpointTarget{}
	} else {
		sess.view.Breakpoints = append([]script.BreakpointTarget(nil), bps...)
	}
	sess.view.UpdatedAt = m.clk.Now().UTC()
	sess.mu.Unlock()
	return sess.snapshot(), nil
}

// SendDebugCommand resumes or steps execution of a paused debug session.
func (m *Manager) SendDebugCommand(sid string, cmd script.DebugCommand) (DebugSessionView, error) {
	sess, err := m.lookupDebugSession(sid)
	if err != nil {
		return DebugSessionView{}, err
	}
	sess.resetIdleTimer()

	if err := sess.ctrl.SendCommand(cmd); err != nil {
		return DebugSessionView{}, errs.New(errs.KindBadRequest, "invalid_debug_command", err.Error())
	}
	if cmd == script.CmdStop {
		sess.cancel()
		sess.setTerminal("stopped", "", nil)
		return sess.snapshot(), nil
	}

	sess.mu.Lock()
	if sess.view.State == "paused" {
		sess.view.State = "running"
		sess.view.Paused = nil
		sess.view.UpdatedAt = m.clk.Now().UTC()
	}
	sess.mu.Unlock()
	m.emitDebugEvent(sess, "debug.resumed")

	return sess.waitStateChange(200 * time.Millisecond), nil
}

// EvalDebugExpression evaluates a bounded watch expression inside the paused stack frame.
func (m *Manager) EvalDebugExpression(ctx context.Context, sid, expr string) (script.EvalResult, error) {
	sess, err := m.lookupDebugSession(sid)
	if err != nil {
		return script.EvalResult{}, err
	}
	sess.resetIdleTimer()
	return sess.ctrl.Eval(ctx, expr), nil
}

// StopDebugSession terminates and removes/marks stopped an active debug session.
func (m *Manager) StopDebugSession(sid string) (DebugSessionView, error) {
	sess, err := m.lookupDebugSession(sid)
	if err != nil {
		return DebugSessionView{}, err
	}
	sess.ctrl.Stop()
	sess.cancel()
	sess.setTerminal("stopped", "", nil)
	return sess.snapshot(), nil
}

func (m *Manager) lookupDebugSession(sid string) (*debugSession, error) {
	m.debugMu.Lock()
	sess := m.debugSessions[sid]
	m.debugMu.Unlock()
	if sess == nil {
		return nil, errs.New(errs.KindNotFound, "debug_session_not_found", fmt.Sprintf("debug session %q not found", sid))
	}
	return sess, nil
}

func (m *Manager) runDebugDAG(
	ctx context.Context,
	sess *debugSession,
	flowID, flowName string,
	def flows.Definition,
	nodeByID map[string]flows.Node,
	edgeByKey map[string]flows.Edge,
	adj map[string][]string,
	inputNode flows.Node,
	libs map[string]script.LibrarySource,
	req StartDebugSessionRequest,
) {
	now := m.clk.Now()
	schema := make(script.MetadataSchema, len(def.Storage.MetadataColumns))
	for _, c := range def.Storage.MetadataColumns {
		schema[c.Name] = script.MetadataType(c.Type)
	}
	ephGlobalFlow := script.NewSharedMap(16<<20, 65536)
	var ephGlobal *script.SharedMap
	disableGM := !m.allowGlobalMap
	if !disableGM {
		ephGlobal = script.NewSharedMap(16<<20, 65536)
	}

	srcAnyMap := make(map[string]any, len(req.SourceMap))
	for k, v := range req.SourceMap {
		srcAnyMap[k] = v
	}
	flowMap := cloneAnyMap(req.FlowMap)
	if flowMap == nil {
		flowMap = make(map[string]any)
	}

	failOrStop := func(err error) {
		if sess.ctrl.IsStopped() || ctx.Err() != nil {
			sess.setTerminal("stopped", "", nil)
		} else {
			sess.setTerminal("error", err.Error(), nil)
		}
	}

	// 1. Optional script source poll(ctx) preview hook if input is a script source
	rawBytes := []byte(req.Payload)
	if (inputNode.Type == "script" || inputNode.Type == "script-source") && rawBytes == nil {
		var props struct {
			Language string `json:"language"`
			Code     string `json:"code"`
		}
		_ = json.Unmarshal(inputNode.Properties, &props)
		if strings.TrimSpace(props.Code) != "" && req.Payload == "" {
			_, err := m.script.RunDebug(ctx, script.DebugRunRequest{
				Target: script.BreakpointTarget{Scope: "node", NodeID: inputNode.ID, Role: "source", Enabled: true},
				Source: script.Source{Name: inputNode.ID + ".source", Kind: script.KindScriptSource, Language: effectiveScriptLang(def.ScriptLanguage, props.Language), Code: props.Code, Libraries: libs},
				Input: script.Input{
					MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: inputNode.ID, ReceivedAt: now,
					SourceMap: srcAnyMap, FlowMap: flowMap, GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true,
				},
				Controller: sess.ctrl,
			})
			if err != nil {
				sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "source", Status: "ERROR", Error: err.Error()})
				failOrStop(err)
				return
			}
			sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "source", Status: "EXECUTED"})
		}
	}

	// 2. Flow preprocess
	procRaw := rawBytes
	if def.Scripts.Preprocess != nil && strings.TrimSpace(def.Scripts.Preprocess.Script) != "" {
		out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
			Target: script.BreakpointTarget{Scope: "flow", Role: "preprocess", Enabled: true},
			Source: script.Source{Name: "preprocess", Kind: script.KindPreprocessor, Language: effectiveScriptLang(def.ScriptLanguage, def.Scripts.Preprocess.Language), Code: def.Scripts.Preprocess.Script, Libraries: libs},
			Input: script.Input{
				MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: inputNode.ID, ReceivedAt: now,
				RawString: req.Payload, SourceMap: srcAnyMap, FlowMap: flowMap,
				GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true,
			},
			Controller: sess.ctrl,
		})
		if err != nil {
			sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeKind: "flow", Role: "preprocess", Status: "ERROR", Error: err.Error()})
			failOrStop(err)
			return
		}
		maps.Copy(flowMap, out.FlowMap)
		if out.HasRawString {
			procRaw = []byte(out.RawString)
		}
		sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeKind: "flow", Role: "preprocess", Status: "EXECUTED", OutputPreview: truncatePreview(string(procRaw))})
	}

	// 3. Parse inbound payload
	inboundType := datatype.NormalizeType(req.InboundType)
	if inboundType == "" {
		inboundType = datatype.NormalizeType(inputNode.InboundType)
	}
	if inboundType == "" {
		inboundType = datatype.TypeHL7v2
	}
	doc, pErr := parsePayloadWithProps(inboundType, procRaw, inputNode.InboundProperties)
	if pErr != nil {
		sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "parse", Status: "ERROR", Error: pErr.Error()})
		failOrStop(pErr)
		return
	}
	metaMap := extractNodeMetadata(doc, inboundType, inputNode.MetadataExtract)

	// 4. Input filter
	if inputNode.Filter != nil && strings.TrimSpace(inputNode.Filter.Script) != "" {
		out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
			Target: script.BreakpointTarget{Scope: "node", NodeID: inputNode.ID, Role: "filter", Enabled: true},
			Source: script.Source{Name: inputNode.ID + ".filter", Kind: script.KindFilter, Language: effectiveScriptLang(def.ScriptLanguage, inputNode.Filter.Language), Code: inputNode.Filter.Script, Libraries: libs},
			Input: script.Input{
				MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: inputNode.ID, ReceivedAt: now,
				InboundType: inboundType, Document: doc.Clone(), SourceMap: srcAnyMap, FlowMap: flowMap,
				GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true, MetadataSchema: schema,
			},
			Controller: sess.ctrl,
		})
		if err != nil {
			sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "filter", Status: "ERROR", Error: err.Error()})
			failOrStop(err)
			return
		}
		mergeMeta(metaMap, out.Metadata)
		maps.Copy(flowMap, out.FlowMap)
		if !out.Accepted {
			sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "filter", Status: "FILTERED", Metadata: cloneStrMap(metaMap)})
			sess.setTerminal("completed", "", nil)
			return
		}
		sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "filter", Status: "ACCEPTED", Metadata: cloneStrMap(metaMap)})
	}

	// 5. Input transformer
	outboundType := datatype.NormalizeType(inputNode.OutboundType)
	if outboundType == "" {
		outboundType = inboundType
	}
	if inputNode.Transformer != nil && strings.TrimSpace(inputNode.Transformer.Script) != "" {
		out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
			Target: script.BreakpointTarget{Scope: "node", NodeID: inputNode.ID, Role: "transformer", Enabled: true},
			Source: script.Source{Name: inputNode.ID + ".transformer", Kind: script.KindTransformer, Language: effectiveScriptLang(def.ScriptLanguage, inputNode.Transformer.Language), Code: inputNode.Transformer.Script, Libraries: libs},
			Input: script.Input{
				MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: inputNode.ID, ReceivedAt: now,
				InboundType: inboundType, OutboundType: outboundType, Document: doc, SourceMap: srcAnyMap, FlowMap: flowMap,
				GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true, MetadataSchema: schema,
			},
			Controller: sess.ctrl,
		})
		if err != nil {
			sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "transformer", Status: "ERROR", Error: err.Error()})
			failOrStop(err)
			return
		}
		if d, ok := out.Document.(datatype.Document); ok && d != nil {
			doc = d
		}
		mergeMeta(metaMap, out.Metadata)
		maps.Copy(flowMap, out.FlowMap)
		sess.addTrace(DebugNodeTrace{NodeID: inputNode.ID, NodeName: inputNode.Name, NodeKind: "input", Role: "transformer", Status: "TRANSFORMED", OutputPreview: truncatePreview(string(out.RawOutput)), Metadata: cloneStrMap(metaMap)})
	}

	// 6. Downstream BFS DAG traversal (branch isolated)
	type branch struct {
		fromID   string
		nodeID   string
		doc      datatype.Document
		dataType string
		meta     map[string]string
		flowMap  map[string]any
	}
	var queue []branch
	for _, nextID := range adj[inputNode.ID] {
		queue = append(queue, branch{
			fromID:   inputNode.ID,
			nodeID:   nextID,
			doc:      doc.Clone(),
			dataType: outboundType,
			meta:     cloneStrMap(metaMap),
			flowMap:  cloneAnyMap(flowMap),
		})
	}

	finalOutputs := make(map[string]string)

	for len(queue) > 0 {
		if ctx.Err() != nil || sess.ctrl.IsStopped() {
			sess.setTerminal("stopped", "", finalOutputs)
			return
		}
		cur := queue[0]
		queue = queue[1:]
		node, ok := nodeByID[cur.nodeID]
		if !ok {
			continue
		}
		edge := edgeByKey[edgeScriptKey(cur.fromID, node.ID)]

		inDT := cur.dataType
		outDT := datatype.NormalizeType(node.OutboundType)
		if outDT == "" {
			outDT = inDT
		}
		connMap := make(map[string]any)

		// Edge filters (fallback to legacy node filter only when edge defines neither Filters nor Filter)
		type debugStep struct {
			target script.BreakpointTarget
			name   string
			op     string
			spec   flows.ScriptSpec
		}
		var filterSteps []debugStep
		hasEdgeFilterList := len(edge.Filters) > 0
		hasEdgeFilterDef := hasEdgeFilterList || (edge.Filter != nil && strings.TrimSpace(edge.Filter.Script) != "")
		if active := edge.ActiveFilters(); len(active) > 0 {
			for idx, st := range active {
				role := "filter"
				name := cur.fromID + "->" + node.ID + ".filter"
				if hasEdgeFilterList {
					role = fmt.Sprintf("filter:%d", idx)
					name = fmt.Sprintf("%s->%s.filter[%d]", cur.fromID, node.ID, idx)
				}
				op := strings.ToUpper(strings.TrimSpace(st.Operator))
				if op == "" {
					op = "AND"
				}
				filterSteps = append(filterSteps, debugStep{
					target: script.BreakpointTarget{Scope: "edge", EdgeFrom: cur.fromID, EdgeTo: node.ID, Role: role, Enabled: true},
					name:   name,
					op:     op,
					spec:   st.ToScriptSpec(),
				})
			}
		} else if !hasEdgeFilterDef && node.Filter != nil && strings.TrimSpace(node.Filter.Script) != "" {
			filterSteps = append(filterSteps, debugStep{
				target: script.BreakpointTarget{Scope: "node", NodeID: node.ID, Role: "filter", Enabled: true},
				name:   node.ID + ".filter",
				op:     "AND",
				spec:   *node.Filter,
			})
		}
		if len(filterSteps) > 0 {
			accepted := true
			failed := false
			for idx, st := range filterSteps {
				if idx > 0 {
					if st.op == "OR" {
						if accepted {
							continue
						}
					} else if !accepted {
						continue
					}
				}
				out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
					Target: st.target,
					Source: script.Source{Name: st.name, Kind: script.KindFilter, Language: effectiveScriptLang(def.ScriptLanguage, st.spec.Language), Code: st.spec.Script, Libraries: libs},
					Input: script.Input{
						MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: node.ID, ReceivedAt: now,
						InboundType: inDT, Document: cur.doc.Clone(), SourceMap: srcAnyMap, FlowMap: cur.flowMap, ConnectorMap: connMap,
						GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true, MetadataSchema: schema,
					},
					Controller: sess.ctrl,
				})
				if err != nil {
					sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: string(node.Kind), Role: st.target.Role, Status: "ERROR", Error: err.Error()})
					failOrStop(err)
					failed = true
					break
				}
				mergeMeta(cur.meta, out.Metadata)
				maps.Copy(cur.flowMap, out.FlowMap)
				maps.Copy(connMap, out.ConnectorMap)
				accepted = out.Accepted
			}
			if failed {
				return
			}
			if !accepted {
				sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: string(node.Kind), Role: "filter", Status: "FILTERED", Metadata: cloneStrMap(cur.meta)})
				continue
			}
		}

		// Edge transformers (fallback to legacy node transformer only when edge defines neither Transformers nor Transformer)
		var encoded []byte
		var xformSteps []debugStep
		hasEdgeXformList := len(edge.Transformers) > 0
		hasEdgeXformDef := hasEdgeXformList || (edge.Transformer != nil && strings.TrimSpace(edge.Transformer.Script) != "")
		if active := edge.ActiveTransformers(); len(active) > 0 {
			for idx, st := range active {
				role := "transformer"
				name := cur.fromID + "->" + node.ID + ".transformer"
				if hasEdgeXformList {
					role = fmt.Sprintf("transformer:%d", idx)
					name = fmt.Sprintf("%s->%s.transformer[%d]", cur.fromID, node.ID, idx)
				}
				xformSteps = append(xformSteps, debugStep{
					target: script.BreakpointTarget{Scope: "edge", EdgeFrom: cur.fromID, EdgeTo: node.ID, Role: role, Enabled: true},
					name:   name,
					spec:   st.ToScriptSpec(),
				})
			}
		} else if !hasEdgeXformDef && node.Transformer != nil && strings.TrimSpace(node.Transformer.Script) != "" {
			xformSteps = append(xformSteps, debugStep{
				target: script.BreakpointTarget{Scope: "node", NodeID: node.ID, Role: "transformer", Enabled: true},
				name:   node.ID + ".transformer",
				spec:   *node.Transformer,
			})
		}
		for _, st := range xformSteps {
			out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
				Target: st.target,
				Source: script.Source{Name: st.name, Kind: script.KindTransformer, Language: effectiveScriptLang(def.ScriptLanguage, st.spec.Language), Code: st.spec.Script, Libraries: libs},
				Input: script.Input{
					MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: node.ID, ReceivedAt: now,
					InboundType: inDT, OutboundType: outDT, Document: cur.doc, SourceMap: srcAnyMap, FlowMap: cur.flowMap, ConnectorMap: connMap,
					GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true, MetadataSchema: schema,
				},
				Controller: sess.ctrl,
			})
			if err != nil {
				sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: string(node.Kind), Role: st.target.Role, Status: "ERROR", Error: err.Error()})
				failOrStop(err)
				return
			}
			if d, ok := out.Document.(datatype.Document); ok && d != nil {
				cur.doc = d
			}
			encoded = out.RawOutput
			mergeMeta(cur.meta, out.Metadata)
			maps.Copy(cur.flowMap, out.FlowMap)
			maps.Copy(connMap, out.ConnectorMap)
			sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: string(node.Kind), Role: st.target.Role, Status: "TRANSFORMED", OutputPreview: truncatePreview(string(encoded)), Metadata: cloneStrMap(cur.meta)})
		}

		if node.Kind == flows.NodeInternal {
			for _, childID := range adj[node.ID] {
				queue = append(queue, branch{
					fromID:   node.ID,
					nodeID:   childID,
					doc:      cur.doc.Clone(),
					dataType: outDT,
					meta:     cloneStrMap(cur.meta),
					flowMap:  cloneAnyMap(cur.flowMap),
				})
			}
			continue
		}

		// Output dry-run serialization (zero real network/file/livestore IO)
		if encoded == nil {
			var err error
			encoded, err = serializeDocumentWithProps(cur.doc, outDT, node.OutboundProperties)
			if err != nil {
				sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: "output", Role: "encode", Status: "ERROR", Error: err.Error()})
				failOrStop(err)
				return
			}
		}
		if tmpl := strings.TrimSpace(node.Template); !isDefaultPayloadTemplate(tmpl) {
			encoded = []byte(renderConnectorTemplate(tmpl, string(encoded), 0, cur.meta, cur.flowMap))
		}
		finalOutputs[node.ID] = string(encoded)

		// Script output connector `send(msg, ctx)` (dry-run inside debugger)
		if node.Type == "script" || node.Type == "script-dest" {
			var props struct {
				Language string `json:"language"`
				Code     string `json:"code"`
			}
			_ = json.Unmarshal(node.Properties, &props)
			if strings.TrimSpace(props.Code) != "" {
				out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
					Target: script.BreakpointTarget{Scope: "node", NodeID: node.ID, Role: "dest", Enabled: true},
					Source: script.Source{Name: node.ID + ".dest", Kind: script.KindScriptDest, Language: effectiveScriptLang(def.ScriptLanguage, props.Language), Code: props.Code, Libraries: libs},
					Input: script.Input{
						MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: node.ID, ReceivedAt: now,
						InboundType: outDT, OutboundType: outDT, Document: cur.doc, RawString: string(encoded),
						SourceMap: srcAnyMap, FlowMap: cur.flowMap, ConnectorMap: connMap,
						GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true, MetadataSchema: schema,
					},
					Controller: sess.ctrl,
				})
				if err != nil {
					sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: "output", Role: "dest", Status: "ERROR", Error: err.Error()})
					failOrStop(err)
					return
				}
				maps.Copy(cur.flowMap, out.FlowMap)
				maps.Copy(connMap, out.ConnectorMap)
				sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: "output", Role: "dest", Status: "SIMULATED_SENT", OutputPreview: truncatePreview(string(encoded)), Metadata: cloneStrMap(cur.meta)})
			}
		} else {
			sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: "output", Role: "output", Status: "SIMULATED_SENT", OutputPreview: truncatePreview(string(encoded)), Metadata: cloneStrMap(cur.meta)})
		}

		// Optional output response_transformer with synthetic or simulated response
		if node.ResponseTransformer != nil && strings.TrimSpace(node.ResponseTransformer.Script) != "" {
			sim := req.SimulatedResponses[node.ID]
			if sim.Status == "" {
				sim.Status = "AA"
			}
			respDoc, _ := parsePayload(outDT, []byte(sim.Body))
			out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
				Target: script.BreakpointTarget{Scope: "node", NodeID: node.ID, Role: "response_transformer", Enabled: true},
				Source: script.Source{Name: node.ID + ".response_transformer", Kind: script.KindResponseTransformer, Language: effectiveScriptLang(def.ScriptLanguage, node.ResponseTransformer.Language), Code: node.ResponseTransformer.Script, Libraries: libs},
				Input: script.Input{
					MessageID: 0, FlowID: flowID, FlowName: flowName, ConnectorName: node.ID, ReceivedAt: now,
					Document: respDoc, RespStatus: sim.Status, RespText: sim.Text,
					SourceMap: srcAnyMap, FlowMap: cur.flowMap, ConnectorMap: connMap,
					GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true, MetadataSchema: schema,
				},
				Controller: sess.ctrl,
			})
			if err != nil {
				sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: "output", Role: "response_transformer", Status: "ERROR", Error: err.Error()})
				failOrStop(err)
				return
			}
			sess.addTrace(DebugNodeTrace{NodeID: node.ID, NodeName: node.Name, NodeKind: "output", Role: "response_transformer", Status: out.ResponseStatus, Metadata: cloneStrMap(cur.meta)})
		}
	}

	// 7. Flow postprocess
	if def.Scripts.Postprocess != nil && strings.TrimSpace(def.Scripts.Postprocess.Script) != "" {
		_, err := m.script.RunDebug(ctx, script.DebugRunRequest{
			Target: script.BreakpointTarget{Scope: "flow", Role: "postprocess", Enabled: true},
			Source: script.Source{Name: "postprocess", Kind: script.KindPostprocessor, Language: effectiveScriptLang(def.ScriptLanguage, def.Scripts.Postprocess.Language), Code: def.Scripts.Postprocess.Script, Libraries: libs},
			Input: script.Input{
				MessageID: 0, FlowID: flowID, FlowName: flowName, ReceivedAt: now,
				SourceMap: srcAnyMap, FlowMap: flowMap, GlobalFlowMap: ephGlobalFlow, GlobalMap: ephGlobal, DisableGlobalMap: disableGM, DryRun: true,
			},
			Controller: sess.ctrl,
		})
		if err != nil {
			sess.addTrace(DebugNodeTrace{NodeID: flowID, NodeKind: "flow", Role: "postprocess", Status: "ERROR", Error: err.Error()})
			failOrStop(err)
			return
		}
		sess.addTrace(DebugNodeTrace{NodeID: flowID, NodeKind: "flow", Role: "postprocess", Status: "EXECUTED"})
	}

	sess.setTerminal("completed", "", finalOutputs)
}

// StartLibraryDebugSessionRequest configures an interactive Lua or JavaScript library simulation & debug session.
type StartLibraryDebugSessionRequest struct {
	Name        string                    `json:"name"`
	Version     string                    `json:"version,omitempty"`
	Language    string                    `json:"language,omitempty"`
	Code        string                    `json:"code,omitempty"`
	HarnessCode string                    `json:"harness_code"`
	Breakpoints []script.BreakpointTarget `json:"breakpoints,omitempty"`
	StopOnEntry bool                      `json:"stop_on_entry,omitempty"`
	OwnerID     string                    `json:"-"`
}

// StartLibraryDebugSession starts an isolated simulation & interactive Lua or JavaScript debug session for a library module.
func (m *Manager) StartLibraryDebugSession(ctx context.Context, req StartLibraryDebugSessionRequest) (DebugSessionView, error) {
	if err := library.ValidateName(strings.TrimSpace(req.Name), false); err != nil {
		return DebugSessionView{}, err
	}
	req.Name = strings.TrimSpace(req.Name)
	if strings.TrimSpace(req.HarnessCode) == "" {
		return DebugSessionView{}, errs.New(errs.KindValidation, "empty_harness_code", "harness_code is required")
	}

	libs, _ := m.publishedLibraries(ctx)
	lang := strings.TrimSpace(req.Language)
	if strings.TrimSpace(req.Code) != "" {
		if lang == "" && m.libraries != nil {
			if lv, err := m.libraries.Get(ctx, req.Name, req.Version); err == nil {
				lang = lv.Language
			}
		}
		libs[req.Name] = script.LibrarySource{
			Name:     req.Name,
			Version:  req.Version,
			Language: lang,
			Code:     req.Code,
		}
	} else if m.libraries != nil {
		lv, err := m.libraries.Get(ctx, req.Name, req.Version)
		if err != nil {
			return DebugSessionView{}, err
		}
		if lang == "" {
			lang = lv.Language
		}
		libs[req.Name] = script.LibrarySource{
			Name:     lv.Name,
			Version:  lv.Version,
			Language: lv.Language,
			Code:     lv.Code,
		}
	}
	req.Language = lang

	m.debugMu.Lock()
	if m.countActiveDebugSessionsLocked() >= m.debugMaxSessions {
		m.debugMu.Unlock()
		return DebugSessionView{}, errs.New(errs.KindBusy, "debug_sessions_limit", fmt.Sprintf("maximum concurrent debug sessions (%d) reached", m.debugMaxSessions))
	}
	sid := fmt.Sprintf("dbg-%d-%d", m.clk.Now().Unix(), m.debugSeq.Add(1))
	simCtx, cancel := context.WithCancel(context.Background())

	now := m.clk.Now().UTC()
	bps := append([]script.BreakpointTarget(nil), req.Breakpoints...)
	if bps == nil {
		bps = []script.BreakpointTarget{}
	}
	flowKey := "library:" + req.Name

	sess := &debugSession{
		mgr:      m,
		id:       sid,
		flowID:   flowKey,
		ownerID:  req.OwnerID,
		cancel:   cancel,
		notifyCh: make(chan struct{}),
		view: DebugSessionView{
			ID:          sid,
			FlowID:      flowKey,
			OwnerID:     req.OwnerID,
			State:       "running",
			InputNodeID: "harness",
			Breakpoints: bps,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	sess.ctrl = script.NewDebugController(req.Breakpoints, req.StopOnEntry, func(snap script.DebugPauseSnapshot) {
		sess.setPaused(snap)
	})
	sess.idleTimer = time.AfterFunc(m.debugIdleTimeout, func() {
		sess.ctrl.Stop()
		cancel()
		sess.setTerminal("stopped", "debug session expired after idle timeout", nil)
	})
	m.debugSessions[sid] = sess
	m.debugMu.Unlock()

	go m.runDebugLibrary(simCtx, sess, req, libs)

	return sess.waitStateChange(200 * time.Millisecond), nil
}

func (m *Manager) runDebugLibrary(
	ctx context.Context,
	sess *debugSession,
	req StartLibraryDebugSessionRequest,
	libs map[string]script.LibrarySource,
) {
	// Prefix on the same line so line 1 in harness_code stays line 1 in stack/breakpoints.
	srcLang := script.LangLua
	wrapped := "function send(msg, ctx) " + req.HarnessCode + "\nend"
	if script.NormalizeLanguage(req.Language) == script.LangJS {
		srcLang = script.LangJS
		wrapped = "function send(msg, ctx) { " + req.HarnessCode + "\n}"
	}
	out, err := m.script.RunDebug(ctx, script.DebugRunRequest{
		Target: script.BreakpointTarget{Scope: "node", NodeID: "harness", Role: "dest", Enabled: true},
		Source: script.Source{
			Name:      "harness",
			Kind:      script.KindScriptDest,
			Language:  srcLang,
			Code:      wrapped,
			Libraries: libs,
		},
		Input: script.Input{
			FlowID:           "library:" + req.Name,
			ConnectorName:    "harness",
			InboundType:      "raw",
			OutboundType:     "raw",
			DisableGlobalMap: true,
			DryRun:           true,
		},
		Controller: sess.ctrl,
	})
	if err != nil {
		if sess.ctrl.IsStopped() || ctx.Err() != nil {
			sess.setTerminal("stopped", "", nil)
		} else {
			sess.setTerminal("error", err.Error(), nil)
		}
		return
	}

	resultStr := string(out.RawOutput)
	trimmed := strings.TrimSpace(resultStr)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var buf bytes.Buffer
		if json.Indent(&buf, []byte(trimmed), "", "  ") == nil {
			resultStr = buf.String()
		}
	}
	finals := map[string]string{"result": resultStr}
	if len(out.Logs) > 0 {
		if b, mErr := json.Marshal(out.Logs); mErr == nil {
			finals["logs"] = string(b)
		}
	}
	sess.addTrace(DebugNodeTrace{
		NodeID:        "harness",
		NodeName:      req.Name,
		NodeKind:      "library",
		Role:          "dest",
		Status:        "ok",
		OutputPreview: truncatePreview(resultStr),
	})
	sess.setTerminal("completed", "", finals)
}

func truncatePreview(s string) string {
	if len(s) > 512 {
		return s[:512] + "..."
	}
	return s
}

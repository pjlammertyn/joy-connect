// SPDX-License-Identifier: MPL-2.0

// Package engine implements the deployed Flow lifecycle manager, in-process
// MLLP/script DAG message pipeline, queue workers, lease reaper, and script
// dry-run sandbox conforming to docs/spec/engine.md.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/blob"
	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/cluster"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	fhirconn "github.com/pjlammertyn/joy-connect/internal/connector/fhir"
	fileconn "github.com/pjlammertyn/joy-connect/internal/connector/file"
	flowconn "github.com/pjlammertyn/joy-connect/internal/connector/flow"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

// FlowState represents the runtime execution lifecycle state of a deployed flow.
type FlowState string

const (
	StateStopped  FlowState = "STOPPED"
	StateStarting FlowState = "STARTING"
	StateStarted  FlowState = "STARTED"
	StatePaused   FlowState = "PAUSED"
	StateDegraded FlowState = "DEGRADED"
	StateStopping FlowState = "STOPPING"
)

// FlowRuntimeStatus summarizes live deployment state, stats, and node statuses.
type FlowRuntimeStatus struct {
	FlowID    string              `json:"flow_id"`
	Name      string              `json:"name"`
	Revision  int                 `json:"revision"`
	State     FlowState           `json:"state"`
	LastError string              `json:"last_error,omitempty"`
	StartedAt int64               `json:"started_at_ns,omitempty"`
	Stats     livestore.FlowStats `json:"stats"`
	Nodes     map[string]string   `json:"nodes,omitempty"`
}

// MemorySendHook intercepts outbound payloads for `memory` / `noop` connectors or test stubs.
type MemorySendHook func(ctx context.Context, flowID, nodeID string, payload []byte) (ack []byte, retryable bool, err error)

// Options configures Manager dependencies and test injection hooks.
type Options struct {
	Flows             *flows.Store
	Live              *livestore.Store
	DB                *sqlite.Store
	Cluster           *cluster.Coordinator
	VFS               *vfs.Registry
	Script            *script.Engine
	Lookups           *script.LookupStore
	Blobs             *blob.Store
	Connections       *connections.Store
	Libraries         *library.Store
	FlowRouter        *flowconn.Router
	SecretResolver    func(ctx context.Context, name string) (string, error)
	HTTPTransport     http.RoundTripper
	SMTPDialer        func(ctx context.Context, addr string) (net.Conn, error)
	DICOMDial         dicomnet.DialFunc
	Clock             jclk.Clock
	Registry          *metrics.Registry
	Telemetry         *telemetry.Provider
	SSEPublish        func(event string, payload any)
	Listen            func(network, addr string) (net.Listener, error)
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
	MemorySend        MemorySendHook
	AllowGlobalMap    bool
	ScriptSandbox     string
	MaxScriptMemoryMB int
	DrainTimeout      time.Duration
	DebugMaxSessions  int
	DebugIdleTimeout  time.Duration
	DebugEventHandler DebugEventCallback
}

// Manager owns all deployed Flow runtimes cleanly without global mutable state.
type Manager struct {
	flows         *flows.Store
	live          *livestore.Store
	db            *sqlite.Store
	cluster       *cluster.Coordinator
	vfsReg        *vfs.Registry
	fileSeen      *fileconn.SeenStore
	script        *script.Engine
	lookups       *script.LookupStore
	blobs         *blob.Store
	connections   *connections.Store
	libraries     *library.Store
	flowRouter    *flowconn.Router
	modReg        *modules.Registry
	httpTransport http.RoundTripper
	dicomDial     dicomnet.DialFunc
	clk           jclk.Clock
	cwClk         clockwork.Clock
	reg           *metrics.Registry
	telemetry     *telemetry.Provider
	ssePublish    func(event string, payload any)
	listenFn      func(network, addr string) (net.Listener, error)
	dialFn        func(ctx context.Context, network, addr string) (net.Conn, error)
	memSend       MemorySendHook
	drainTimeout  time.Duration

	mu               sync.RWMutex
	deployed         map[string]*deployedFlow
	allowGlobalMap   bool
	globalMap        *script.SharedMap
	flowGlobals      map[string]*script.SharedMap
	debugMaxSessions int
	debugIdleTimeout time.Duration
	debugMu          sync.Mutex
	debugSessions    map[string]*debugSession
	debugSeq         atomic.Int64
	debugEventCb     DebugEventCallback
}

type deployedFlow struct {
	mgr       *Manager
	flow      *flows.Flow
	def       flows.Definition
	schema    script.MetadataSchema
	preset    flows.StoragePreset
	globalMap *script.SharedMap

	preprocess  *script.Compiled
	postprocess *script.Compiled
	onDeploy    *script.Compiled
	onUndeploy  *script.Compiled
	nodeScripts map[string]*nodeCompiledScripts

	adj      map[string][]string
	nodeByID map[string]flows.Node
	inputs   []flows.Node
	outputs  []flows.Node

	listeners   []*mllp.Listener
	senders     map[string]*mllp.Sender
	filePollers []*fileconn.Poller
	fileWriters map[string]*fileconn.Writer
	httpClients map[string]*httpx.Client
	vfsClosers  []vfs.FS
	wakeCh      map[string]chan struct{}

	mu        sync.RWMutex
	state     FlowState
	paused    atomic.Bool
	lastErr   string
	startedAt int64
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	waitMu  sync.Mutex
	waiters map[int64]chan completionNotice
}

type nodeCompiledScripts struct {
	filter      *script.Compiled
	transformer *script.Compiled
	respXform   *script.Compiled
}

type completionNotice struct {
	accepted bool
	ackBytes []byte
	err      error
}

// NewManager constructs the Flow runtime Manager.
func NewManager(opts Options) (*Manager, error) {
	if opts.Flows == nil {
		return nil, errs.New(errs.KindValidation, "nil_flow_store", "flow store is required")
	}
	if opts.Live == nil {
		return nil, errs.New(errs.KindValidation, "nil_live_store", "live store is required")
	}
	clk := opts.Clock
	if clk == nil {
		clk = jclk.Real()
	}
	lookups := opts.Lookups
	if lookups == nil {
		lookups = script.NewLookupStore()
	}
	opts.Lookups = lookups
	opts.Clock = clk
	modReg := buildModuleRegistry(opts)
	scr := opts.Script
	if scr == nil {
		scr = NewScriptEngineWithOptions(opts, lookups, modReg)
	}
	listenFn := opts.Listen
	if listenFn == nil {
		listenFn = net.Listen
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		d := &net.Dialer{}
		dialFn = d.DialContext
	}
	reg := opts.Registry
	if reg == nil {
		reg, _ = metrics.NewRegistry()
	}
	drainTimeout := opts.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = 5 * time.Second
	}
	vfsReg := opts.VFS
	if vfsReg == nil {
		vfsReg = vfs.NewRegistry(nil)
	}
	var fileSeen *fileconn.SeenStore
	if opts.DB != nil {
		fileSeen, _ = fileconn.NewSeenStore(opts.DB)
	}

	debugMax := opts.DebugMaxSessions
	if debugMax <= 0 {
		debugMax = 4
	}
	debugIdle := opts.DebugIdleTimeout
	if debugIdle <= 0 {
		debugIdle = 5 * time.Minute
	}

	m := &Manager{
		flows:            opts.Flows,
		live:             opts.Live,
		db:               opts.DB,
		cluster:          opts.Cluster,
		vfsReg:           vfsReg,
		fileSeen:         fileSeen,
		script:           scr,
		lookups:          lookups,
		blobs:            opts.Blobs,
		connections:      opts.Connections,
		libraries:        opts.Libraries,
		flowRouter:       opts.FlowRouter,
		modReg:           modReg,
		httpTransport:    opts.HTTPTransport,
		dicomDial:        opts.DICOMDial,
		clk:              clk,
		cwClk:            clockwork.NewRealClock(),
		reg:              reg,
		telemetry:        opts.Telemetry,
		ssePublish:       opts.SSEPublish,
		listenFn:         listenFn,
		dialFn:           dialFn,
		memSend:          opts.MemorySend,
		drainTimeout:     drainTimeout,
		deployed:         make(map[string]*deployedFlow),
		allowGlobalMap:   opts.AllowGlobalMap,
		globalMap:        script.NewSharedMap(64<<20, 65536),
		flowGlobals:      make(map[string]*script.SharedMap),
		debugMaxSessions: debugMax,
		debugIdleTimeout: debugIdle,
		debugSessions:    make(map[string]*debugSession),
		debugEventCb:     opts.DebugEventHandler,
	}
	if m.flowRouter == nil && opts.DB != nil {
		m.flowRouter, _ = flowconn.NewRouter(opts.DB, opts.Blobs, flowconn.TargetSubmitFunc(func(ctx context.Context, targetFlowID, targetNodeID string, payload []byte, meta map[string]string) (int64, error) {
			res, err := m.SubmitMessage(ctx, targetFlowID, targetNodeID, payload, meta)
			return res.MessageID, err
		}), clk)
	}
	return m, nil
}

// NewScriptEngine constructs a script.Engine wired with all M7–M9 pure, DB, external, FHIR, and DICOM modules.
func NewScriptEngine(opts Options) *script.Engine {
	lookups := opts.Lookups
	if lookups == nil {
		lookups = script.NewLookupStore()
	}
	return NewScriptEngineWithOptions(opts, lookups, buildModuleRegistry(opts))
}

// NewScriptEngineWithOptions constructs a script.Engine honoring sandbox mode and memory caps.
func NewScriptEngineWithOptions(opts Options, lookups *script.LookupStore, modReg *modules.Registry) *script.Engine {
	return script.NewEngine(script.EngineOptions{
		Lookups:                  lookups,
		SandboxMode:              opts.ScriptSandbox,
		MaxMemoryMB:              opts.MaxScriptMemoryMB,
		ExtraBaseInstaller:       modReg.InstallBase,
		ExtraInvocationInstaller: modReg.InstallInvocation,
	})
}

// NewScriptEngineWithRegistry constructs a script.Engine bound to a pre-built module Registry.
func NewScriptEngineWithRegistry(lookups *script.LookupStore, modReg *modules.Registry) *script.Engine {
	return script.NewEngine(script.EngineOptions{
		Lookups:                  lookups,
		ExtraBaseInstaller:       modReg.InstallBase,
		ExtraInvocationInstaller: modReg.InstallInvocation,
	})
}

func buildModuleRegistry(opts Options) *modules.Registry {
	return modules.NewRegistry(modules.Dependencies{
		Blobs:          opts.Blobs,
		Connections:    opts.Connections,
		DB:             opts.DB,
		SecretResolver: opts.SecretResolver,
		Clock:          opts.Clock,
		HTTPTransport:  opts.HTTPTransport,
		SMTPDialer:     opts.SMTPDialer,
		Extra: map[string]modules.ExtraInstaller{
			"fhir": fhirconn.NewLuaInstaller(fhirconn.LuaDeps{
				Connections:    opts.Connections,
				SecretResolver: opts.SecretResolver,
				HTTPTransport:  opts.HTTPTransport,
				Clock:          opts.Clock,
			}),
			"dicom": dicomconn.NewLuaInstaller(dicomconn.LuaDeps{
				Connections: opts.Connections,
				Blobs:       opts.Blobs,
				DB:          opts.DB,
				Dial:        opts.DICOMDial,
				Clock:       opts.Clock,
			}),
		},
	})
}

// ReloadLookups reads all Lookup Tables from SQLite and atomically swaps them into script.LookupStore.
func (m *Manager) ReloadLookups(ctx context.Context) error {
	maps, err := m.live.AllLookupMaps(ctx)
	if err != nil {
		return err
	}
	m.lookups.Swap(maps)
	return nil
}

// DeployFlow compiles scripts/libraries, builds routing tables, and registers the flow cleanly.
func (m *Manager) DeployFlow(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	fl, err := m.flows.Get(ctx, flowID)
	if err != nil {
		return FlowRuntimeStatus{}, err
	}
	if err := m.ReloadLookups(ctx); err != nil {
		return FlowRuntimeStatus{}, err
	}
	libs, err := m.live.PublishedLibrarySources(ctx)
	if err != nil {
		return FlowRuntimeStatus{}, err
	}

	df, err := m.compileFlow(ctx, &fl, libs)
	if err != nil {
		return FlowRuntimeStatus{}, err
	}

	m.mu.Lock()
	old := m.deployed[flowID]
	m.mu.Unlock()
	if old != nil {
		_ = m.stopDeployed(ctx, old)
		m.runUndeploy(ctx, old)
		old.closeScripts()
	}

	m.mu.Lock()
	m.deployed[flowID] = df
	m.mu.Unlock()

	if df.onDeploy != nil {
		gm, disableGM := m.effectiveGlobalMap()
		if _, err := m.script.Run(ctx, df.onDeploy, script.Input{
			FlowID:           fl.ID,
			FlowName:         fl.Name,
			GlobalFlowMap:    df.globalMap,
			GlobalMap:        gm,
			DisableGlobalMap: disableGM,
		}); err != nil {
			df.setState(StateStopped, err.Error())
			return df.status(ctx), errs.Wrap(errs.KindValidation, "deploy_script_failed", "on_deploy script failed", err)
		}
	}

	m.publish("flow.deployed", map[string]any{"flow_id": fl.ID, "revision": fl.Revision})
	return df.status(ctx), nil
}

// UndeployFlow stops a deployed flow, runs on_undeploy, and releases compiled script VMs.
func (m *Manager) UndeployFlow(ctx context.Context, flowID string) error {
	m.mu.Lock()
	df, ok := m.deployed[flowID]
	if ok {
		delete(m.deployed, flowID)
	}
	m.mu.Unlock()
	if !ok {
		return errs.New(errs.KindNotFound, "flow_not_deployed", fmt.Sprintf("flow %q is not deployed", flowID))
	}
	err := m.stopDeployed(ctx, df)
	m.runUndeploy(ctx, df)
	df.closeScripts()
	m.publish("flow.undeployed", map[string]any{"flow_id": flowID})
	return err
}

// StartFlow deploys if necessary and starts input listeners and destination queue workers.
func (m *Manager) StartFlow(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	m.mu.RLock()
	df := m.deployed[flowID]
	m.mu.RUnlock()

	if df == nil {
		if _, err := m.DeployFlow(ctx, flowID); err != nil {
			return FlowRuntimeStatus{}, err
		}
		m.mu.RLock()
		df = m.deployed[flowID]
		m.mu.RUnlock()
	}

	df.mu.Lock()
	if df.state == StateStarted {
		df.mu.Unlock()
		return df.status(ctx), nil
	}
	if df.state == StatePaused {
		df.paused.Store(false)
		df.state = StateStarted
		df.mu.Unlock()
		df.wakeAll()
		return df.status(ctx), nil
	}
	df.state = StateStarting
	df.lastErr = ""
	runCtx, cancel := context.WithCancel(context.Background())
	df.cancel = cancel
	df.mu.Unlock()

	// Reap stale SENDING leases left by previous crash/stop before spawning workers
	_, _ = m.live.ReapExpiredLeases(ctx, flowID, m.clk.Now())

	// Build output senders and queue worker loops
	for _, outNode := range df.outputs {
		if err := m.startOutputNode(runCtx, df, outNode); err != nil {
			cancel()
			_ = m.stopDeployed(ctx, df)
			df.setState(StateStopped, err.Error())
			return df.status(ctx), err
		}
	}

	// Build and bind input listeners
	for _, inNode := range df.inputs {
		if err := m.startInputNode(runCtx, df, inNode); err != nil {
			cancel()
			_ = m.stopDeployed(ctx, df)
			df.setState(StateStopped, err.Error())
			return df.status(ctx), err
		}
	}

	// Background lease reaper every 10s
	df.wg.Add(1)
	go func() {
		defer df.wg.Done()
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				_, _ = m.live.ReapExpiredLeases(runCtx, df.flow.ID, m.clk.Now())
			}
		}
	}()

	df.mu.Lock()
	df.state = StateStarted
	df.startedAt = m.clk.Now().UnixNano()
	df.paused.Store(false)
	df.mu.Unlock()

	df.wakeAll()
	m.publish("flow.started", map[string]any{"flow_id": flowID})
	return df.status(ctx), nil
}

// StopFlow stops listeners and drains workers cleanly.
func (m *Manager) StopFlow(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	m.mu.RLock()
	df := m.deployed[flowID]
	m.mu.RUnlock()
	if df == nil {
		return FlowRuntimeStatus{FlowID: flowID, State: StateStopped}, nil
	}
	err := m.stopDeployed(ctx, df)
	m.publish("flow.stopped", map[string]any{"flow_id": flowID})
	return df.status(ctx), err
}

// PauseFlow pauses output queue dispatch and new ingest processing without closing listeners.
func (m *Manager) PauseFlow(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	m.mu.RLock()
	df := m.deployed[flowID]
	m.mu.RUnlock()
	if df == nil {
		return FlowRuntimeStatus{}, errs.New(errs.KindNotFound, "flow_not_deployed", fmt.Sprintf("flow %q is not deployed", flowID))
	}
	df.mu.Lock()
	if df.state == StateStarted {
		df.paused.Store(true)
		df.state = StatePaused
	}
	df.mu.Unlock()
	m.publish("flow.paused", map[string]any{"flow_id": flowID})
	return df.status(ctx), nil
}

// Status returns runtime state and live statistics for flowID.
func (m *Manager) Status(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	m.mu.RLock()
	df := m.deployed[flowID]
	m.mu.RUnlock()
	if df != nil {
		return df.status(ctx), nil
	}
	fl, err := m.flows.Get(ctx, flowID)
	if err != nil {
		return FlowRuntimeStatus{}, err
	}
	stats, _ := m.live.GetFlowStats(ctx, flowID)
	return FlowRuntimeStatus{
		FlowID:   fl.ID,
		Name:     fl.Name,
		Revision: fl.Revision,
		State:    StateStopped,
		Stats:    stats,
	}, nil
}

// Shutdown stops all deployed flows and releases script VMs gracefully.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.RLock()
	list := make([]*deployedFlow, 0, len(m.deployed))
	for _, df := range m.deployed {
		list = append(list, df)
	}
	m.mu.RUnlock()

	var firstErr error
	for _, df := range list {
		if err := m.stopDeployed(ctx, df); err != nil && firstErr == nil {
			firstErr = err
		}
		m.runUndeploy(ctx, df)
		df.closeScripts()
	}
	m.shutdownDebugSessions()
	if m.script != nil {
		if err := m.script.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) stopDeployed(ctx context.Context, df *deployedFlow) error {
	df.mu.Lock()
	if df.state == StateStopped {
		df.mu.Unlock()
		return nil
	}
	df.state = StateStopping
	cancel := df.cancel
	listeners := append([]*mllp.Listener(nil), df.listeners...)
	senders := df.senders
	pollers := append([]*fileconn.Poller(nil), df.filePollers...)
	vfsClosers := append([]vfs.FS(nil), df.vfsClosers...)
	httpClients := df.httpClients
	df.mu.Unlock()

	stopCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var stopCancel context.CancelFunc
		stopCtx, stopCancel = context.WithTimeout(ctx, m.drainTimeout)
		defer stopCancel()
	}

	for _, ln := range listeners {
		_ = ln.Stop(stopCtx)
	}
	for _, p := range pollers {
		p.Stop()
	}
	if cancel != nil {
		cancel()
	}
	for _, snd := range senders {
		_ = snd.Close()
	}
	df.wg.Wait()
	for _, fsH := range vfsClosers {
		_ = fsH.Close()
	}
	for _, hc := range httpClients {
		if hc != nil && hc.HTTPClient() != nil {
			hc.HTTPClient().CloseIdleConnections()
		}
	}

	df.mu.Lock()
	df.listeners = nil
	df.senders = make(map[string]*mllp.Sender)
	df.filePollers = nil
	df.fileWriters = make(map[string]*fileconn.Writer)
	df.httpClients = make(map[string]*httpx.Client)
	df.vfsClosers = nil
	df.state = StateStopped
	df.paused.Store(false)
	df.mu.Unlock()
	return nil
}

func (m *Manager) effectiveGlobalMap() (*script.SharedMap, bool) {
	if !m.allowGlobalMap {
		return nil, true
	}
	return m.globalMap, false
}

func (m *Manager) runUndeploy(ctx context.Context, df *deployedFlow) {
	if df.onUndeploy == nil {
		return
	}
	gm, disableGM := m.effectiveGlobalMap()
	_, _ = m.script.Run(ctx, df.onUndeploy, script.Input{
		FlowID:           df.flow.ID,
		FlowName:         df.flow.Name,
		GlobalFlowMap:    df.globalMap,
		GlobalMap:        gm,
		DisableGlobalMap: disableGM,
	})
}

func (df *deployedFlow) getOrCreateHTTPClient(nodeID, baseURL string, tr http.RoundTripper, clk jclk.Clock) *httpx.Client {
	df.mu.Lock()
	defer df.mu.Unlock()
	if df.httpClients == nil {
		df.httpClients = make(map[string]*httpx.Client)
	}
	if hc, ok := df.httpClients[nodeID]; ok {
		return hc
	}
	hc := httpx.NewClient(httpx.ClientOptions{
		Egress:    httpx.EgressPolicy{BaseURL: baseURL, AllowAnyPublic: true},
		Transport: tr,
		Clock:     clk,
	})
	df.httpClients[nodeID] = hc
	return hc
}

func (df *deployedFlow) setState(st FlowState, errMsg string) {
	df.mu.Lock()
	df.state = st
	df.lastErr = errMsg
	df.mu.Unlock()
}

func (df *deployedFlow) status(ctx context.Context) FlowRuntimeStatus {
	df.mu.RLock()
	st := FlowRuntimeStatus{
		FlowID:    df.flow.ID,
		Name:      df.flow.Name,
		Revision:  df.flow.Revision,
		State:     df.state,
		LastError: df.lastErr,
		StartedAt: df.startedAt,
		Nodes:     make(map[string]string),
	}
	for id, snd := range df.senders {
		h := snd.Health()
		if h.Degraded {
			st.Nodes[id] = "DEGRADED"
		} else if h.Connected {
			st.Nodes[id] = "CONNECTED"
		} else {
			st.Nodes[id] = "IDLE"
		}
	}
	for _, ln := range df.listeners {
		_ = ln.Health()
	}
	df.mu.RUnlock()
	st.Stats, _ = df.mgr.live.GetFlowStats(ctx, df.flow.ID)
	return st
}

func (df *deployedFlow) wakeAll() {
	for _, ch := range df.wakeCh {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) publish(event string, payload any) {
	if m.ssePublish != nil {
		m.ssePublish(event, payload)
	}
}

func (m *Manager) getFlowGlobalMap(flowID string) *script.SharedMap {
	m.mu.Lock()
	defer m.mu.Unlock()
	gm := m.flowGlobals[flowID]
	if gm == nil {
		gm = script.NewSharedMap(16<<20, 65536)
		m.flowGlobals[flowID] = gm
	}
	return gm
}

func (m *Manager) compileFlow(ctx context.Context, fl *flows.Flow, libs map[string]script.LibrarySource) (*deployedFlow, error) {
	def := fl.Definition
	schema := make(script.MetadataSchema, len(def.Storage.MetadataColumns))
	for _, c := range def.Storage.MetadataColumns {
		schema[c.Name] = script.MetadataType(c.Type)
	}
	preset := def.Storage.Preset
	if preset == "" {
		preset = flows.PresetProduction
	}

	compileOne := func(name string, kind script.Kind, spec *flows.ScriptSpec) (*script.Compiled, error) {
		if spec == nil || strings.TrimSpace(spec.Script) == "" {
			return nil, nil
		}
		return m.script.Compile(ctx, script.Source{
			Name:      name,
			Kind:      kind,
			Language:  effectiveScriptLang(def.ScriptLanguage, spec.Language),
			Code:      spec.Script,
			Libraries: libs,
		})
	}

	pre, err := compileOne("preprocess", script.KindPreprocessor, def.Scripts.Preprocess)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "compile_preprocess", "compile preprocess script", err)
	}
	post, err := compileOne("postprocess", script.KindPostprocessor, def.Scripts.Postprocess)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "compile_postprocess", "compile postprocess script", err)
	}
	onDep, err := compileOne("on_deploy", script.KindDeploy, def.Scripts.OnDeploy)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "compile_on_deploy", "compile on_deploy script", err)
	}
	onUndep, err := compileOne("on_undeploy", script.KindUndeploy, def.Scripts.OnUndeploy)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "compile_on_undeploy", "compile on_undeploy script", err)
	}

	df := &deployedFlow{
		mgr:         m,
		flow:        fl,
		def:         def,
		schema:      schema,
		preset:      preset,
		globalMap:   m.getFlowGlobalMap(fl.ID),
		preprocess:  pre,
		postprocess: post,
		onDeploy:    onDep,
		onUndeploy:  onUndep,
		nodeScripts: make(map[string]*nodeCompiledScripts),
		adj:         make(map[string][]string),
		nodeByID:    make(map[string]flows.Node),
		senders:     make(map[string]*mllp.Sender),
		fileWriters: make(map[string]*fileconn.Writer),
		httpClients: make(map[string]*httpx.Client),
		wakeCh:      make(map[string]chan struct{}),
		state:       StateStopped,
		waiters:     make(map[int64]chan completionNotice),
	}

	for _, n := range def.Nodes {
		if n.Enabled != nil && !*n.Enabled {
			continue
		}
		df.nodeByID[n.ID] = n
		switch n.Kind {
		case flows.NodeInput:
			df.inputs = append(df.inputs, n)
		case flows.NodeOutput:
			df.outputs = append(df.outputs, n)
			df.wakeCh[n.ID] = make(chan struct{}, 16)
		}
		ns := &nodeCompiledScripts{}
		if ns.filter, err = compileOne(n.ID+".filter", script.KindFilter, n.Filter); err != nil {
			df.closeScripts()
			return nil, errs.Wrap(errs.KindValidation, "compile_filter", fmt.Sprintf("node %q filter compile error", n.ID), err)
		}
		if ns.transformer, err = compileOne(n.ID+".transformer", script.KindTransformer, n.Transformer); err != nil {
			df.closeScripts()
			return nil, errs.Wrap(errs.KindValidation, "compile_transformer", fmt.Sprintf("node %q transformer compile error", n.ID), err)
		}
		if ns.respXform, err = compileOne(n.ID+".response_transformer", script.KindResponseTransformer, n.ResponseTransformer); err != nil {
			df.closeScripts()
			return nil, errs.Wrap(errs.KindValidation, "compile_resp_xform", fmt.Sprintf("node %q response transformer compile error", n.ID), err)
		}
		df.nodeScripts[n.ID] = ns
	}

	for _, e := range def.Edges {
		if e.Enabled != nil && !*e.Enabled {
			continue
		}
		if _, ok1 := df.nodeByID[e.From]; ok1 {
			if _, ok2 := df.nodeByID[e.To]; ok2 {
				df.adj[e.From] = append(df.adj[e.From], e.To)
			}
		}
	}

	return df, nil
}

func (df *deployedFlow) closeScripts() {
	for _, c := range []*script.Compiled{df.preprocess, df.postprocess, df.onDeploy, df.onUndeploy} {
		if c != nil {
			c.Close()
		}
	}
	for _, ns := range df.nodeScripts {
		for _, c := range []*script.Compiled{ns.filter, ns.transformer, ns.respXform} {
			if c != nil {
				c.Close()
			}
		}
	}
}

type mllpInputProps struct {
	ListenAddress  string   `json:"listen_address"`
	Port           int      `json:"port"`
	MaxConnections int      `json:"max_connections"`
	MaxMessageSize int      `json:"max_message_size"`
	ACKPolicy      string   `json:"ack_policy"`
	ACKMode        string   `json:"ack_mode"`
	ACKErrorDetail bool     `json:"ack_error_detail"`
	AllowedCIDRs   []string `json:"allowed_cidrs"`
}

type mllpOutputProps struct {
	Host            string `json:"host"`
	Port            int    `json:"port"`
	ConnectTimeout  int    `json:"connect_timeout_ms"`
	ResponseTimeout int    `json:"response_timeout_ms"`
	ExpectACK       *bool  `json:"expect_ack"`
}

func (m *Manager) startInputNode(runCtx context.Context, df *deployedFlow, n flows.Node) error {
	switch strings.ToLower(n.Type) {
	case "file":
		cfg, err := fileconn.ParseSourceConfig(n.Properties)
		if err != nil {
			return fmt.Errorf("file input %q properties: %w", n.ID, err)
		}
		fsys, err := m.vfsReg.Open(runCtx, cfg.VFS)
		if err != nil {
			return fmt.Errorf("file input %q open vfs: %w", n.ID, err)
		}
		var (
			fencingMu    sync.RWMutex
			fencingLease string
			fencingTok   int64
		)
		poller, err := fileconn.NewPoller(fsys, m.fileSeen, m.clk, df.flow.ID, n.ID, cfg, func(ctx context.Context, payload []byte, meta fileconn.IngestMetadata) error {
			if m.cluster != nil {
				fencingMu.RLock()
				lName, tok := fencingLease, fencingTok
				fencingMu.RUnlock()
				if tok > 0 {
					valid, ferr := m.cluster.CheckFencingToken(ctx, lName, tok)
					if ferr != nil || !valid {
						return nil // fenced; skip cleanly
					}
				}
			}
			srcMap := map[string]string{
				"file_path":   meta.Path,
				"file_name":   meta.Name,
				"batch_index": fmt.Sprintf("%d", meta.BatchIndex),
				"batch_size":  fmt.Sprintf("%d", meta.BatchSize),
			}
			_, _, enqErr := m.enqueueInbound(ctx, df, n, payload, srcMap, "ON_RECEIPT_STORED")
			return enqErr
		})
		if err != nil {
			_ = fsys.Close()
			return err
		}
		df.mu.Lock()
		df.filePollers = append(df.filePollers, poller)
		df.vfsClosers = append(df.vfsClosers, fsys)
		df.mu.Unlock()
		if m.cluster != nil {
			leaseName := fmt.Sprintf("poller:%s:%s", df.flow.ID, n.ID)
			interval := cfg.PollInterval
			if interval <= 0 {
				interval = 5 * time.Second
			}
			df.wg.Add(1)
			go func() {
				defer df.wg.Done()
				m.cluster.RunWithLease(runCtx, leaseName, func(leaseCtx context.Context, token int64) error {
					fencingMu.Lock()
					fencingLease = leaseName
					fencingTok = token
					fencingMu.Unlock()
					defer func() {
						fencingMu.Lock()
						fencingTok = 0
						fencingMu.Unlock()
					}()
					checkAndPoll := func() bool {
						valid, ferr := m.cluster.CheckFencingToken(leaseCtx, leaseName, token)
						if ferr != nil || !valid {
							return false
						}
						_ = poller.PollOnce(leaseCtx)
						return true
					}
					if !checkAndPoll() {
						return nil
					}
					ticker := time.NewTicker(interval)
					defer ticker.Stop()
					for {
						select {
						case <-leaseCtx.Done():
							return nil
						case <-ticker.C:
							if !checkAndPoll() {
								return nil
							}
						}
					}
				})
			}()
		} else {
			poller.Start(runCtx)
		}
		return nil
	case "mllp":
	default:
		return nil // memory/noop input receives via SubmitMessage directly
	}
	var props mllpInputProps
	if len(n.Properties) > 0 {
		if err := json.Unmarshal(n.Properties, &props); err != nil {
			return fmt.Errorf("input %q properties: %w", n.ID, err)
		}
	}
	if props.ListenAddress == "" && props.Port == 0 {
		return nil // Virtual input driven via SubmitMessage unless address/port given
	}
	addr := net.JoinHostPort(defaultStr(props.ListenAddress, "127.0.0.1"), fmt.Sprintf("%d", props.Port))
	netLn, err := m.listenFn("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %q on %s: %w", n.ID, addr, err)
	}

	mllpLn, err := mllp.NewListener(mllp.ListenerConfig{
		FlowID:         df.flow.ID,
		ConnectorName:  n.ID,
		MaxConnections: props.MaxConnections,
		MaxMessageSize: props.MaxMessageSize,
		ACKMode:        mllp.ACKModePolicy(props.ACKMode),
		ACKErrorDetail: props.ACKErrorDetail,
		AllowedCIDRs:   props.AllowedCIDRs,
		Registry:       m.reg,
	})
	if err != nil {
		_ = netLn.Close()
		return err
	}
	df.listeners = append(df.listeners, mllpLn)

	ackPolicy := strings.ToUpper(defaultStr(props.ACKPolicy, "ON_RECEIPT_STORED"))
	disp := &flowDispatcher{mgr: m, df: df, inputNode: n, ackPolicy: ackPolicy}

	df.wg.Add(1)
	go func() {
		defer df.wg.Done()
		_ = mllpLn.Serve(runCtx, netLn, disp)
	}()
	return nil
}

func (m *Manager) startOutputNode(runCtx context.Context, df *deployedFlow, n flows.Node) error {
	switch strings.ToLower(n.Type) {
	case "file":
		cfg, err := fileconn.ParseDestConfig(n.Properties)
		if err != nil {
			return fmt.Errorf("file output %q properties: %w", n.ID, err)
		}
		fsys, err := m.vfsReg.Open(runCtx, cfg.VFS)
		if err != nil {
			return fmt.Errorf("file output %q open vfs: %w", n.ID, err)
		}
		w, err := fileconn.NewWriter(fsys, m.clk, nil, cfg)
		if err != nil {
			_ = fsys.Close()
			return err
		}
		df.mu.Lock()
		df.fileWriters[n.ID] = w
		df.vfsClosers = append(df.vfsClosers, fsys)
		df.mu.Unlock()
	case "mllp":
		var props mllpOutputProps
		if len(n.Properties) > 0 {
			if err := json.Unmarshal(n.Properties, &props); err != nil {
				return fmt.Errorf("output %q properties: %w", n.ID, err)
			}
		}
		if props.Host != "" && props.Port > 0 {
			snd, err := mllp.NewSender(mllp.SenderConfig{
				FlowID:          df.flow.ID,
				ConnectorName:   n.ID,
				Address:         net.JoinHostPort(props.Host, fmt.Sprintf("%d", props.Port)),
				ConnectTimeout:  time.Duration(props.ConnectTimeout) * time.Millisecond,
				ResponseTimeout: time.Duration(props.ResponseTimeout) * time.Millisecond,
				ExpectACK:       props.ExpectACK,
				DialContext:     m.dialFn,
				Clock:           m.cwClk,
				Registry:        m.reg,
			})
			if err != nil {
				return err
			}
			df.mu.Lock()
			df.senders[n.ID] = snd
			df.mu.Unlock()
		}
	}

	threads := 1
	if n.Queue != nil && n.Queue.Threads > 0 {
		threads = n.Queue.Threads
	}
	for i := 0; i < threads; i++ {
		df.wg.Add(1)
		go func() {
			defer df.wg.Done()
			m.workerLoop(runCtx, df, n)
		}()
	}
	return nil
}

type flowDispatcher struct {
	mgr       *Manager
	df        *deployedFlow
	inputNode flows.Node
	ackPolicy string
}

func (d *flowDispatcher) Dispatch(ctx context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
	if d.df.paused.Load() {
		return mllp.DispatchResult{}, mllp.ErrBusy
	}
	msgID, waitCh, err := d.mgr.enqueueInbound(ctx, d.df, d.inputNode, msg.Raw, msg.SourceMap, d.ackPolicy)
	if err != nil {
		return mllp.DispatchResult{}, err
	}
	if d.ackPolicy == "ON_RECEIPT_STORED" || waitCh == nil {
		return mllp.DispatchResult{Accepted: true}, nil
	}
	_ = msgID
	timeout := 30 * time.Second
	select {
	case notice := <-waitCh:
		if notice.err != nil {
			return mllp.DispatchResult{}, notice.err
		}
		return mllp.DispatchResult{Accepted: notice.accepted, ACK: notice.ackBytes}, nil
	case <-time.After(timeout):
		return mllp.DispatchResult{}, errors.New("processing timeout")
	case <-ctx.Done():
		return mllp.DispatchResult{}, ctx.Err()
	}
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func effectiveScriptLang(flowLang, specLang string) string {
	if s := strings.TrimSpace(specLang); s != "" {
		return script.NormalizeLanguage(s)
	}
	if s := strings.TrimSpace(flowLang); s != "" {
		return script.NormalizeLanguage(s)
	}
	return script.LangLua
}

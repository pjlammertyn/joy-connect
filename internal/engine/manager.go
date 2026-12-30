// SPDX-License-Identifier: MPL-2.0

// Package engine implements the deployed Flow lifecycle manager, in-process
// MLLP/script DAG message pipeline, queue workers, lease reaper, and script
// dry-run sandbox conforming to docs/spec/engine.md.
package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/blob"
	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/cluster"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dbconn "github.com/pjlammertyn/joy-connect/internal/connector/db"
	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	docconn "github.com/pjlammertyn/joy-connect/internal/connector/document"
	fhirconn "github.com/pjlammertyn/joy-connect/internal/connector/fhir"
	fileconn "github.com/pjlammertyn/joy-connect/internal/connector/file"
	flowconn "github.com/pjlammertyn/joy-connect/internal/connector/flow"
	httpconn "github.com/pjlammertyn/joy-connect/internal/connector/http"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	scriptconn "github.com/pjlammertyn/joy-connect/internal/connector/script"
	smtpconn "github.com/pjlammertyn/joy-connect/internal/connector/smtp"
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

// FlowRuntimeStatus summarizes live deployment state, live/lifetime stats, 60s history, and node statuses.
type FlowRuntimeStatus struct {
	FlowID        string                  `json:"flow_id"`
	Name          string                  `json:"name"`
	Revision      int                     `json:"revision"`
	State         FlowState               `json:"state"`
	LastError     string                  `json:"last_error,omitempty"`
	DeployedAt    int64                   `json:"deployed_at_ns,omitempty"`
	StartedAt     int64                   `json:"started_at_ns,omitempty"`
	Stats         livestore.FlowStats     `json:"stats"`
	LifetimeStats livestore.FlowStats     `json:"lifetime_stats"`
	History       []livestore.StatsBucket `json:"history,omitempty"`
	Nodes         map[string]string       `json:"nodes,omitempty"`
}

// MemorySendHook intercepts outbound payloads for `memory` / `noop` connectors or test stubs.
type MemorySendHook func(ctx context.Context, flowID, nodeID string, payload []byte) (ack []byte, retryable bool, err error)

// ArchiveDetailLoader retrieves archived message details from Parquet for reprocessing.
type ArchiveDetailLoader interface {
	GetMessageDetail(ctx context.Context, flowID string, messageID int64, includeContent bool) (*livestore.MessageDetail, error)
}

// Options configures Manager dependencies and test injection hooks.
type Options struct {
	Flows             *flows.Store
	Live              *livestore.Store
	ArchiveLoader     ArchiveDetailLoader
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
	Logger            *slog.Logger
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
	flows             *flows.Store
	live              *livestore.Store
	db                *sqlite.Store
	cluster           *cluster.Coordinator
	vfsReg            *vfs.Registry
	fileSeen          *fileconn.SeenStore
	scriptCheckpoints *scriptconn.CheckpointStore
	script            *script.Engine
	lookups           *script.LookupStore
	blobs             *blob.Store
	connections       *connections.Store
	libraries         *library.Store
	flowRouter        *flowconn.Router
	modReg            *modules.Registry
	httpTransport     http.RoundTripper
	smtpDialer        func(ctx context.Context, addr string) (net.Conn, error)
	dicomDial         dicomnet.DialFunc
	clk               jclk.Clock
	cwClk             clockwork.Clock
	reg               *metrics.Registry
	telemetry         *telemetry.Provider
	log               *slog.Logger
	ssePublish        func(event string, payload any)
	listenFn          func(network, addr string) (net.Listener, error)
	dialFn            func(ctx context.Context, network, addr string) (net.Conn, error)
	secretResolver    func(ctx context.Context, name string) (string, error)
	memSend           MemorySendHook
	drainTimeout      time.Duration

	mu               sync.RWMutex
	archiveLoader    ArchiveDetailLoader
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
	edgeScripts map[string]*edgeCompiledScripts
	edgeMeta    map[string]flows.Edge

	adj      map[string][]string
	nodeByID map[string]flows.Node
	inputs   []flows.Node
	outputs  []flows.Node

	listeners     []*mllp.Listener
	listenersByID map[string]*mllp.Listener
	httpServers   []*http.Server
	senders       map[string]*mllp.Sender
	filePollers   []*fileconn.Poller
	fileWriters   map[string]*fileconn.Writer
	dbPollers     []*dbconn.Poller
	dbWriters     map[string]*dbconn.Writer
	docWriters    map[string]*docconn.Writer
	smtpSenders   map[string]*smtpconn.Sender
	httpClients   map[string]*httpx.Client
	vfsClosers    []vfs.FS
	wakeCh        map[string]chan struct{}

	mu              sync.RWMutex
	state           FlowState
	paused          atomic.Bool
	lastStatusPubNs atomic.Int64
	lastErr         string
	deployedAt      int64
	startedAt       int64
	cancel          context.CancelFunc
	wg              sync.WaitGroup

	waitMu  sync.Mutex
	waiters map[int64]chan completionNotice

	hasOrderingKeys bool
	t2ChainMu       sync.Mutex
	t2Tail          chan struct{}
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
	var scriptCheckpoints *scriptconn.CheckpointStore
	if opts.DB != nil {
		fileSeen, _ = fileconn.NewSeenStore(opts.DB)
		scriptCheckpoints, _ = scriptconn.NewCheckpointStore(opts.DB, clk)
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
		flows:             opts.Flows,
		live:              opts.Live,
		db:                opts.DB,
		cluster:           opts.Cluster,
		vfsReg:            vfsReg,
		fileSeen:          fileSeen,
		scriptCheckpoints: scriptCheckpoints,
		script:            scr,
		lookups:           lookups,
		blobs:             opts.Blobs,
		connections:       opts.Connections,
		libraries:         opts.Libraries,
		flowRouter:        opts.FlowRouter,
		modReg:            modReg,
		httpTransport:     opts.HTTPTransport,
		smtpDialer:        opts.SMTPDialer,
		dicomDial:         opts.DICOMDial,
		clk:               clk,
		cwClk:             clockwork.NewRealClock(),
		reg:               reg,
		telemetry:         opts.Telemetry,
		log:               opts.Logger,
		ssePublish:        opts.SSEPublish,
		listenFn:          listenFn,
		dialFn:            dialFn,
		secretResolver:    opts.SecretResolver,
		memSend:           opts.MemorySend,
		drainTimeout:      drainTimeout,
		deployed:          make(map[string]*deployedFlow),
		archiveLoader:     opts.ArchiveLoader,
		allowGlobalMap:    opts.AllowGlobalMap,
		globalMap:         script.NewSharedMap(64<<20, 65536),
		flowGlobals:       make(map[string]*script.SharedMap),
		debugMaxSessions:  debugMax,
		debugIdleTimeout:  debugIdle,
		debugSessions:     make(map[string]*debugSession),
		debugEventCb:      opts.DebugEventHandler,
	}
	if m.flowRouter == nil && opts.DB != nil {
		m.flowRouter, _ = flowconn.NewRouter(opts.DB, opts.Blobs, flowconn.TargetSubmitFunc(func(ctx context.Context, targetFlowID, targetNodeID string, payload []byte, meta map[string]string) (int64, error) {
			res, err := m.SubmitMessage(ctx, targetFlowID, targetNodeID, payload, meta)
			return res.MessageID, err
		}), clk)
	}
	return m, nil
}

// SetArchiveLoader attaches an archived message detail loader used as fallback by ReprocessMessage.
func (m *Manager) SetArchiveLoader(loader ArchiveDetailLoader) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.archiveLoader = loader
	m.mu.Unlock()
}

func (m *Manager) logger() *slog.Logger {
	if m.log != nil {
		return m.log
	}
	return slog.New(slog.DiscardHandler)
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

// publishedLibraries merges embedded std.* packs, legacy livestore published
// libraries, and published versions from library.Store (newest version wins).
func (m *Manager) publishedLibraries(ctx context.Context) (map[string]script.LibrarySource, error) {
	libs := make(map[string]script.LibrarySource)
	for _, p := range library.StdPacks() {
		libs[p.Name] = script.LibrarySource{Name: p.Name, Version: p.Version, Language: "lua", Code: p.Code}
	}
	if m.live != nil {
		if legacy, err := m.live.PublishedLibrarySources(ctx); err == nil {
			for name, src := range legacy {
				libs[name] = src
			}
		}
	}
	if m.libraries != nil {
		items, err := m.libraries.List(ctx, "", false)
		if err != nil {
			return libs, err
		}
		seen := make(map[string]bool)
		for _, item := range items {
			if item.ReadOnly || seen[item.Name] {
				continue
			}
			seen[item.Name] = true
			libs[item.Name] = script.LibrarySource{
				Name:     item.Name,
				Version:  item.Version,
				Language: item.Language,
				Code:     item.Code,
			}
		}
	}
	return libs, nil
}

// RestoreReport summarizes the result of restoring persisted flow deployments on engine startup.
type RestoreReport struct {
	Restored []string          `json:"restored,omitempty"`
	Started  []string          `json:"started,omitempty"`
	Errors   map[string]string `json:"errors,omitempty"`
}

func (m *Manager) deployCompiled(ctx context.Context, flowID string, pinnedRevision int, preservedDeployedAtNs int64, persist bool) (*deployedFlow, flows.Flow, error) {
	fl, err := m.flows.Get(ctx, flowID)
	if err != nil {
		return nil, flows.Flow{}, err
	}
	if pinnedRevision > 0 && pinnedRevision != fl.Revision {
		rev, rErr := m.flows.GetRevision(ctx, flowID, pinnedRevision)
		if rErr == nil {
			fl.Revision = rev.Revision
			fl.Definition = rev.Definition
			fl.DefinitionHash = rev.DefinitionHash
		} else if !errs.HasKind(rErr, errs.KindNotFound) {
			return nil, flows.Flow{}, rErr
		}
	}
	if err := m.ReloadLookups(ctx); err != nil {
		return nil, flows.Flow{}, err
	}
	libs, err := m.publishedLibraries(ctx)
	if err != nil {
		return nil, flows.Flow{}, err
	}

	df, err := m.compileFlow(ctx, &fl, libs)
	if err != nil {
		return nil, flows.Flow{}, err
	}
	if preservedDeployedAtNs > 0 {
		df.deployedAt = preservedDeployedAtNs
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
			return df, fl, errs.Wrap(errs.KindValidation, "deploy_script_failed", "on_deploy script failed", err)
		}
	}

	if persist {
		if old != nil {
			_ = m.live.FlushLifetimeStats(ctx)
		}
		m.live.ResetLiveFlowStats(fl.ID)
		if err := m.flows.MarkDeployed(ctx, fl.ID, fl.Revision, df.deployedAt); err != nil {
			return df, fl, err
		}
	}

	m.publish("flow.deployed", map[string]any{"flow_id": fl.ID, "revision": fl.Revision})
	return df, fl, nil
}

// RestoreDeployedFlows reloads all persisted flow deployments at their deployed revisions
// and auto-starts flows whose effective initial_state is "started".
// Flows with initial_state "stopped" remain deployed in STOPPED state.
func (m *Manager) RestoreDeployedFlows(ctx context.Context) (RestoreReport, error) {
	deps, err := m.flows.ListDeployments(ctx)
	if err != nil {
		return RestoreReport{}, err
	}
	report := RestoreReport{Errors: make(map[string]string)}
	type restoredEntry struct {
		flowID    string
		df        *deployedFlow
		fl        flows.Flow
		hasPoller bool
	}
	var nonPollers []restoredEntry
	var pollers []restoredEntry

	for _, dep := range deps {
		df, fl, dErr := m.deployCompiled(ctx, dep.FlowID, dep.Revision, dep.DeployedAtNs, false)
		if dErr != nil {
			if errs.HasKind(dErr, errs.KindNotFound) {
				_, _ = m.flows.MarkUndeployed(ctx, dep.FlowID)
				continue
			}
			report.Errors[dep.FlowID] = dErr.Error()
			continue
		}
		report.Restored = append(report.Restored, dep.FlowID)
		hasPoller := false
		for _, inNode := range df.inputs {
			if isPollerInputType(inNode.Type) {
				hasPoller = true
				break
			}
		}
		entry := restoredEntry{flowID: dep.FlowID, df: df, fl: fl, hasPoller: hasPoller}
		if hasPoller {
			pollers = append(pollers, entry)
		} else {
			nonPollers = append(nonPollers, entry)
		}
	}

	startGroup := func(entries []restoredEntry) {
		for _, entry := range entries {
			if entry.fl.Definition.EffectiveInitialState() != flows.InitialStateStarted {
				m.publishFlowStatus(ctx, entry.df, true)
				continue
			}
			if _, sErr := m.StartFlow(ctx, entry.flowID); sErr != nil {
				report.Errors[entry.flowID] = sErr.Error()
				continue
			}
			report.Started = append(report.Started, entry.flowID)
		}
	}
	startGroup(nonPollers)
	startGroup(pollers)

	return report, nil
}

// DeployFlow compiles scripts/libraries, builds routing tables, and registers the flow cleanly.
// Flows with initial_state "started" (the default) are started automatically after deployment.
func (m *Manager) DeployFlow(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	df, fl, err := m.deployCompiled(ctx, flowID, 0, 0, true)
	if err != nil {
		m.logger().Error("flow deploy failed", "flow_id", flowID, "err", err)
		if df != nil {
			return df.status(ctx), err
		}
		return FlowRuntimeStatus{}, err
	}
	m.logger().Info("flow deployed",
		"flow_id", flowID,
		"flow_name", fl.Name,
		"revision", fl.Revision,
		"initial_state", fl.Definition.EffectiveInitialState(),
	)
	if fl.Definition.EffectiveInitialState() == flows.InitialStateStarted {
		return m.StartFlow(ctx, flowID)
	}
	m.publishFlowStatus(ctx, df, true)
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
		existed, uErr := m.flows.MarkUndeployed(ctx, flowID)
		if uErr != nil {
			return uErr
		}
		if existed {
			m.logger().Info("flow undeployed", "flow_id", flowID)
			m.publish("flow.undeployed", map[string]any{"flow_id": flowID})
			return nil
		}
		return errs.New(errs.KindNotFound, "flow_not_deployed", fmt.Sprintf("flow %q is not deployed", flowID))
	}
	err := m.stopDeployed(ctx, df)
	m.runUndeploy(ctx, df)
	df.closeScripts()
	_ = m.live.FlushLifetimeStats(ctx)
	if _, uErr := m.flows.MarkUndeployed(ctx, flowID); err == nil && uErr != nil {
		err = uErr
	}
	m.logger().Info("flow undeployed", "flow_id", flowID, "flow_name", df.flow.Name)
	m.publish("flow.undeployed", map[string]any{"flow_id": flowID})
	return err
}

// StartFlow deploys if necessary and starts input listeners and destination queue workers.
func (m *Manager) StartFlow(ctx context.Context, flowID string) (FlowRuntimeStatus, error) {
	m.mu.RLock()
	df := m.deployed[flowID]
	m.mu.RUnlock()

	if df == nil {
		var err error
		df, _, err = m.deployCompiled(ctx, flowID, 0, 0, true)
		if err != nil {
			m.logger().Error("flow start failed during deploy", "flow_id", flowID, "err", err)
			if df != nil {
				return df.status(ctx), err
			}
			return FlowRuntimeStatus{}, err
		}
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
		m.logger().Info("flow resumed", "flow_id", flowID, "flow_name", df.flow.Name)
		return df.status(ctx), nil
	}
	df.state = StateStarting
	df.lastErr = ""
	runCtx, cancel := context.WithCancel(context.Background())
	df.cancel = cancel
	df.mu.Unlock()

	m.logger().Info("flow starting",
		"flow_id", flowID,
		"flow_name", df.flow.Name,
		"revision", df.flow.Revision,
		"inputs", len(df.inputs),
		"outputs", len(df.outputs),
	)

	// Reap stale SENDING leases left by previous crash/stop before spawning workers
	_, _ = m.live.ReapExpiredLeases(ctx, flowID, m.clk.Now())

	// Build output senders and queue worker loops
	for _, outNode := range df.outputs {
		if err := m.startOutputNode(runCtx, df, outNode); err != nil {
			m.logger().Error("flow start failed", "flow_id", flowID, "flow_name", df.flow.Name, "node_id", outNode.ID, "err", err)
			cancel()
			_ = m.stopDeployed(ctx, df)
			df.setState(StateStopped, err.Error())
			return df.status(ctx), err
		}
		m.logger().Info("connector started", "flow_id", flowID, "node_id", outNode.ID, "node_kind", outNode.Kind, "connector_type", outNode.Type)
	}

	// Build and bind input listeners before starting pollers so local loopback
	// sources never emit into an unbound listener during startup.
	for _, inNode := range df.inputs {
		if isPollerInputType(inNode.Type) {
			continue
		}
		if err := m.startInputNode(runCtx, df, inNode); err != nil {
			m.logger().Error("flow start failed", "flow_id", flowID, "flow_name", df.flow.Name, "node_id", inNode.ID, "err", err)
			cancel()
			_ = m.stopDeployed(ctx, df)
			df.setState(StateStopped, err.Error())
			return df.status(ctx), err
		}
		m.logger().Info("connector started", "flow_id", flowID, "node_id", inNode.ID, "node_kind", inNode.Kind, "connector_type", inNode.Type)
	}
	for _, inNode := range df.inputs {
		if !isPollerInputType(inNode.Type) {
			continue
		}
		if err := m.startInputNode(runCtx, df, inNode); err != nil {
			m.logger().Error("flow start failed", "flow_id", flowID, "flow_name", df.flow.Name, "node_id", inNode.ID, "err", err)
			cancel()
			_ = m.stopDeployed(ctx, df)
			df.setState(StateStopped, err.Error())
			return df.status(ctx), err
		}
		m.logger().Info("connector started", "flow_id", flowID, "node_id", inNode.ID, "node_kind", inNode.Kind, "connector_type", inNode.Type)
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
				_ = m.live.FlushLifetimeStats(runCtx)
			}
		}
	}()

	df.mu.Lock()
	df.state = StateStarted
	df.startedAt = m.clk.Now().UnixNano()
	df.paused.Store(false)
	df.mu.Unlock()

	df.wakeAll()
	m.logger().Info("flow started", "flow_id", flowID, "flow_name", df.flow.Name, "revision", df.flow.Revision)
	m.publish("flow.started", map[string]any{"flow_id": flowID})
	m.publishFlowStatus(ctx, df, true)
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
	m.logger().Info("flow stopped", "flow_id", flowID, "flow_name", df.flow.Name)
	m.publish("flow.stopped", map[string]any{"flow_id": flowID})
	m.publishFlowStatus(ctx, df, true)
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
	m.logger().Info("flow paused", "flow_id", flowID, "flow_name", df.flow.Name)
	m.publish("flow.paused", map[string]any{"flow_id": flowID})
	m.publishFlowStatus(ctx, df, true)
	return df.status(ctx), nil
}

// IsDeployed reports whether flowID currently has a compiled runtime registered in the Manager.
func (m *Manager) IsDeployed(flowID string) bool {
	m.mu.RLock()
	_, ok := m.deployed[flowID]
	m.mu.RUnlock()
	return ok
}

// DeployedFlowStatusEntry pairs a deployed flow's in-memory runtime status with its metadata for scoped filtering.
type DeployedFlowStatusEntry struct {
	Status FlowRuntimeStatus
	Flow   *flows.Flow
}

// AllDeployedStatuses returns in-memory runtime statuses for all currently deployed flows without querying SQLite.
func (m *Manager) AllDeployedStatuses(ctx context.Context) []DeployedFlowStatusEntry {
	m.mu.RLock()
	list := make([]*deployedFlow, 0, len(m.deployed))
	for _, df := range m.deployed {
		list = append(list, df)
	}
	m.mu.RUnlock()

	out := make([]DeployedFlowStatusEntry, 0, len(list))
	for _, df := range list {
		out = append(out, DeployedFlowStatusEntry{
			Status: df.status(ctx),
			Flow:   df.flow,
		})
	}
	slices.SortFunc(out, func(a, b DeployedFlowStatusEntry) int {
		return strings.Compare(a.Status.FlowID, b.Status.FlowID)
	})
	return out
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
	return FlowRuntimeStatus{
		FlowID:        fl.ID,
		Name:          fl.Name,
		Revision:      fl.Revision,
		State:         StateStopped,
		Stats:         m.live.GetFlowStatsSnapshot(flowID),
		LifetimeStats: m.live.GetLifetimeFlowStatsSnapshot(flowID),
		History:       m.live.GetFlowStatsHistory(flowID),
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

	m.logger().Info("engine manager shutting down", "deployed_flows", len(list))
	var firstErr error
	for _, df := range list {
		if err := m.stopDeployed(ctx, df); err != nil && firstErr == nil {
			firstErr = err
		}
		m.runUndeploy(ctx, df)
		df.closeScripts()
	}
	m.shutdownDebugSessions()
	_ = m.live.FlushLifetimeStats(ctx)
	if m.script != nil {
		if err := m.script.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	m.logger().Info("engine manager shutdown complete")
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
	httpServers := append([]*http.Server(nil), df.httpServers...)
	senders := df.senders
	pollers := append([]*fileconn.Poller(nil), df.filePollers...)
	dbPollers := append([]*dbconn.Poller(nil), df.dbPollers...)
	dbWriters := df.dbWriters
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
	for _, srv := range httpServers {
		_ = srv.Shutdown(stopCtx)
	}
	for _, p := range pollers {
		p.Stop()
	}
	for _, dp := range dbPollers {
		dp.Stop()
	}
	if cancel != nil {
		cancel()
	}
	for _, snd := range senders {
		_ = snd.Close()
	}
	df.wg.Wait()
	for _, dp := range dbPollers {
		_ = dp.Close()
	}
	for _, dw := range dbWriters {
		_ = dw.Close()
	}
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
	df.listenersByID = make(map[string]*mllp.Listener)
	df.httpServers = nil
	df.senders = make(map[string]*mllp.Sender)
	df.filePollers = nil
	df.fileWriters = make(map[string]*fileconn.Writer)
	df.dbPollers = nil
	df.dbWriters = make(map[string]*dbconn.Writer)
	df.docWriters = make(map[string]*docconn.Writer)
	df.smtpSenders = make(map[string]*smtpconn.Sender)
	df.httpClients = make(map[string]*httpx.Client)
	df.vfsClosers = nil
	df.state = StateStopped
	df.paused.Store(false)
	df.mu.Unlock()
	_ = m.live.FlushLifetimeStats(stopCtx)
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
		FlowID:     df.flow.ID,
		Name:       df.flow.Name,
		Revision:   df.flow.Revision,
		State:      df.state,
		LastError:  df.lastErr,
		DeployedAt: df.deployedAt,
		StartedAt:  df.startedAt,
		Nodes:      make(map[string]string),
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
	for id, ln := range df.listenersByID {
		h := ln.Health()
		if !h.Listening && h.LastError != "" {
			st.Nodes[id] = "DEGRADED"
		} else if h.Listening && h.OpenConns > 0 {
			st.Nodes[id] = "CONNECTED"
		} else if h.Listening {
			st.Nodes[id] = "LISTENING"
		} else {
			st.Nodes[id] = "IDLE"
		}
	}
	df.mu.RUnlock()
	st.Stats = df.mgr.live.GetFlowStatsSnapshot(df.flow.ID)
	st.LifetimeStats = df.mgr.live.GetLifetimeFlowStatsSnapshot(df.flow.ID)
	st.History = df.mgr.live.GetFlowStatsHistory(df.flow.ID)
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

const flowStatusThrottleNs = int64(250 * time.Millisecond)

func (m *Manager) publishFlowStatus(ctx context.Context, df *deployedFlow, force bool) {
	if m.ssePublish == nil || df == nil {
		return
	}
	now := m.clk.Now().UnixNano()
	if force {
		df.lastStatusPubNs.Store(now)
	} else {
		last := df.lastStatusPubNs.Load()
		if now-last < flowStatusThrottleNs {
			return
		}
		if !df.lastStatusPubNs.CompareAndSwap(last, now) {
			return
		}
	}
	st := df.status(ctx)
	st.History = nil
	m.publish("flow.status", st)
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
		mgr:           m,
		flow:          fl,
		def:           def,
		schema:        schema,
		preset:        preset,
		globalMap:     m.getFlowGlobalMap(fl.ID),
		preprocess:    pre,
		postprocess:   post,
		onDeploy:      onDep,
		onUndeploy:    onUndep,
		nodeScripts:   make(map[string]*nodeCompiledScripts),
		edgeScripts:   make(map[string]*edgeCompiledScripts),
		edgeMeta:      make(map[string]flows.Edge),
		adj:           make(map[string][]string),
		nodeByID:      make(map[string]flows.Node),
		senders:       make(map[string]*mllp.Sender),
		listenersByID: make(map[string]*mllp.Listener),
		fileWriters:   make(map[string]*fileconn.Writer),
		dbWriters:     make(map[string]*dbconn.Writer),
		docWriters:    make(map[string]*docconn.Writer),
		smtpSenders:   make(map[string]*smtpconn.Sender),
		httpClients:   make(map[string]*httpx.Client),
		wakeCh:        make(map[string]chan struct{}),
		state:         StateStopped,
		deployedAt:    m.clk.Now().UnixNano(),
		waiters:       make(map[int64]chan completionNotice),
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
			if n.Queue != nil && (strings.TrimSpace(n.Queue.OrderingKeyColumn) != "" || strings.TrimSpace(n.Queue.OrderingKeyExpr) != "") {
				df.hasOrderingKeys = true
			}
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
				key := edgeScriptKey(e.From, e.To)
				df.adj[e.From] = append(df.adj[e.From], e.To)
				df.edgeMeta[key] = e
				es := &edgeCompiledScripts{}
				if activeFilters := e.ActiveFilters(); len(activeFilters) > 0 {
					for idx, st := range activeFilters {
						sp := st.ToScriptSpec()
						stepName := e.From + "->" + e.To + fmt.Sprintf(".filter[%d]", idx)
						if st.Name != "" {
							stepName = e.From + "->" + e.To + ".filter:" + st.Name
						}
						comp, err := compileOne(stepName, script.KindFilter, &sp)
						if err != nil {
							df.closeScripts()
							return nil, errs.Wrap(errs.KindValidation, "compile_edge_filter", fmt.Sprintf("edge %q->%q filter step %d compile error", e.From, e.To, idx+1), err)
						}
						if comp != nil {
							op := strings.ToUpper(strings.TrimSpace(st.Operator))
							if op == "" {
								op = "AND"
							}
							es.filters = append(es.filters, compiledFilterStep{
								name:     st.Name,
								operator: op,
								script:   comp,
							})
						}
					}
				}
				if activeXforms := e.ActiveTransformers(); len(activeXforms) > 0 {
					for idx, st := range activeXforms {
						sp := st.ToScriptSpec()
						stepName := e.From + "->" + e.To + fmt.Sprintf(".transformer[%d]", idx)
						if st.Name != "" {
							stepName = e.From + "->" + e.To + ".transformer:" + st.Name
						}
						comp, err := compileOne(stepName, script.KindTransformer, &sp)
						if err != nil {
							df.closeScripts()
							return nil, errs.Wrap(errs.KindValidation, "compile_edge_transformer", fmt.Sprintf("edge %q->%q transformer step %d compile error", e.From, e.To, idx+1), err)
						}
						if comp != nil {
							es.transformers = append(es.transformers, compiledTransformerStep{
								name:   st.Name,
								script: comp,
							})
						}
					}
				}
				if len(es.filters) > 0 || len(es.transformers) > 0 {
					df.edgeScripts[key] = es
				}
			}
		}
	}
	for from, targets := range df.adj {
		if len(targets) > 1 {
			slices.SortStableFunc(targets, func(a, b string) int {
				pa := df.edgeMeta[edgeScriptKey(from, a)].Priority
				pb := df.edgeMeta[edgeScriptKey(from, b)].Priority
				if pa < pb {
					return -1
				}
				if pa > pb {
					return 1
				}
				return 0
			})
		}
	}

	return df, nil
}

func edgeScriptKey(from, to string) string {
	return from + "\x00" + to
}

type compiledFilterStep struct {
	name     string
	operator string // "AND" (default) | "OR"
	script   *script.Compiled
}

type compiledTransformerStep struct {
	name   string
	script *script.Compiled
}

type edgeCompiledScripts struct {
	filters      []compiledFilterStep
	transformers []compiledTransformerStep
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
	for _, es := range df.edgeScripts {
		for _, fs := range es.filters {
			if fs.script != nil {
				fs.script.Close()
			}
		}
		for _, ts := range es.transformers {
			if ts.script != nil {
				ts.script.Close()
			}
		}
	}
}

type mllpServerTLSProps struct {
	Enabled      *bool  `json:"enabled,omitempty"`
	CertRef      string `json:"cert_ref,omitempty"`
	KeyRef       string `json:"key_ref,omitempty"`
	CertFile     string `json:"cert_file,omitempty"`
	KeyFile      string `json:"key_file,omitempty"`
	MinVersion   string `json:"min_version,omitempty"`
	MaxVersion   string `json:"max_version,omitempty"`
	ClientAuth   string `json:"client_auth,omitempty"`
	ClientCARef  string `json:"client_ca_ref,omitempty"`
	ClientCAFile string `json:"client_ca_file,omitempty"`
	AllowPeers   any    `json:"allow_peers,omitempty"`
}

type mllpClientTLSProps struct {
	Enabled            *bool  `json:"enabled,omitempty"`
	CARef              string `json:"ca_ref,omitempty"`
	CAFile             string `json:"ca_file,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	MTLSEnabled        *bool  `json:"mtls_enabled,omitempty"`
	ClientCertRef      string `json:"client_cert_ref,omitempty"`
	ClientKeyRef       string `json:"client_key_ref,omitempty"`
	ClientCertFile     string `json:"client_cert_file,omitempty"`
	ClientKeyFile      string `json:"client_key_file,omitempty"`
	MinVersion         string `json:"min_version,omitempty"`
	MaxVersion         string `json:"max_version,omitempty"`
	PinSHA256          any    `json:"pin_sha256,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	IUnderstand        bool   `json:"i_understand,omitempty"`
}

type mllpInputProps struct {
	ListenAddress    string              `json:"listen_address"`
	Port             int                 `json:"port"`
	MaxConnections   int                 `json:"max_connections"`
	MaxConnsPerIP    int                 `json:"max_conns_per_ip"`
	MaxMessageSize   int                 `json:"max_message_size"`
	IdleTimeoutMs    int                 `json:"idle_timeout_ms"`
	ReceiveTimeoutMs int                 `json:"receive_timeout_ms"`
	WriteTimeoutMs   int                 `json:"write_timeout_ms"`
	ExpectACK        *bool               `json:"expect_ack"`
	ACKPolicy        string              `json:"ack_policy"`
	ACKMode          string              `json:"ack_mode"`
	NAKOnError       string              `json:"nak_on_error"`
	ACKErrorDetail   bool                `json:"ack_error_detail"`
	AllowedCIDRs     []string            `json:"allowed_cidrs"`
	TLS              *mllpServerTLSProps `json:"tls,omitempty"`
}

type mllpOutputProps struct {
	Host            string              `json:"host"`
	Port            int                 `json:"port"`
	MaxMessageSize  int                 `json:"max_message_size"`
	KeepConnection  *bool               `json:"keep_connection"`
	IdleCloseMs     int                 `json:"idle_close_ms"`
	ConnectTimeout  int                 `json:"connect_timeout_ms"`
	WriteTimeoutMs  int                 `json:"write_timeout_ms"`
	ResponseTimeout int                 `json:"response_timeout_ms"`
	ExpectACK       *bool               `json:"expect_ack"`
	ACKCorrelation  string              `json:"ack_correlation"`
	OnAE            string              `json:"on_ae"`
	OnAR            string              `json:"on_ar"`
	OnGarbageACK    string              `json:"on_garbage_ack"`
	TLS             *mllpClientTLSProps `json:"tls,omitempty"`
}

func (m *Manager) resolveTLSRef(ctx context.Context, raw string) ([]byte, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", nil
	}
	var secretName string
	switch {
	case len(s) > 9 && strings.HasPrefix(s, "${secret:") && strings.HasSuffix(s, "}"):
		secretName = strings.TrimSpace(s[9 : len(s)-1])
	case len(s) > 7 && strings.HasPrefix(s, "secret:"):
		secretName = strings.TrimSpace(s[7:])
	}
	if secretName != "" {
		if m.secretResolver == nil {
			return nil, "", fmt.Errorf("secret resolver not configured for %q", s)
		}
		val, err := m.secretResolver(ctx, secretName)
		if err != nil {
			return nil, "", fmt.Errorf("resolve secret %q: %w", secretName, err)
		}
		return []byte(val), "", nil
	}
	if strings.Contains(s, "-----BEGIN ") {
		return []byte(s), "", nil
	}
	return nil, s, nil
}

func parseAllowPeers(raw any) ([]mllp.PeerMatcher, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil, nil
		}
		var out []mllp.PeerMatcher
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			key, val, ok := strings.Cut(tok, "=")
			if !ok {
				return nil, fmt.Errorf("invalid allow_peers token %q (expected cn=..., san=..., or sha256=...)", tok)
			}
			val = strings.TrimSpace(val)
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "cn":
				out = append(out, mllp.PeerMatcher{CN: val})
			case "san":
				out = append(out, mllp.PeerMatcher{SAN: val})
			case "sha256":
				out = append(out, mllp.PeerMatcher{SHA256: val})
			default:
				return nil, fmt.Errorf("invalid allow_peers matcher key %q (expected cn, san, or sha256)", key)
			}
		}
		return out, nil
	case []any:
		var out []mllp.PeerMatcher
		for i, item := range v {
			obj, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid allow_peers[%d]: expected object", i)
			}
			var pm mllp.PeerMatcher
			if cn, ok := obj["cn"].(string); ok {
				pm.CN = strings.TrimSpace(cn)
			}
			if san, ok := obj["san"].(string); ok {
				pm.SAN = strings.TrimSpace(san)
			}
			if sha, ok := obj["sha256"].(string); ok {
				pm.SHA256 = strings.TrimSpace(sha)
			}
			if pm.CN == "" && pm.SAN == "" && pm.SHA256 == "" {
				return nil, fmt.Errorf("invalid allow_peers[%d]: at least one of cn, san, or sha256 is required", i)
			}
			out = append(out, pm)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("invalid allow_peers type %T", raw)
	}
}

func parsePinSHA256(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		var out []string
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok != "" {
				out = append(out, tok)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func (m *Manager) buildMLLPServerTLS(ctx context.Context, p *mllpServerTLSProps) (mllp.ServerTLSConfig, error) {
	if p == nil {
		return mllp.ServerTLSConfig{}, nil
	}
	if p.Enabled != nil && !*p.Enabled {
		return mllp.ServerTLSConfig{}, nil
	}
	if p.Enabled == nil && p.CertRef == "" && p.CertFile == "" && p.KeyRef == "" && p.KeyFile == "" {
		return mllp.ServerTLSConfig{}, nil
	}
	certPEM, certFile, err := m.resolveTLSRef(ctx, defaultStr(p.CertRef, p.CertFile))
	if err != nil {
		return mllp.ServerTLSConfig{}, fmt.Errorf("tls.cert_ref: %w", err)
	}
	keyPEM, keyFile, err := m.resolveTLSRef(ctx, defaultStr(p.KeyRef, p.KeyFile))
	if err != nil {
		return mllp.ServerTLSConfig{}, fmt.Errorf("tls.key_ref: %w", err)
	}
	caPEM, caFile, err := m.resolveTLSRef(ctx, defaultStr(p.ClientCARef, p.ClientCAFile))
	if err != nil {
		return mllp.ServerTLSConfig{}, fmt.Errorf("tls.client_ca_ref: %w", err)
	}
	allowPeers, err := parseAllowPeers(p.AllowPeers)
	if err != nil {
		return mllp.ServerTLSConfig{}, fmt.Errorf("tls.allow_peers: %w", err)
	}
	return mllp.ServerTLSConfig{
		Enabled:      true,
		CertPEM:      certPEM,
		CertFile:     certFile,
		KeyPEM:       keyPEM,
		KeyFile:      keyFile,
		MinVersion:   p.MinVersion,
		MaxVersion:   p.MaxVersion,
		ClientAuth:   mllp.ClientAuthMode(strings.ToLower(strings.TrimSpace(p.ClientAuth))),
		ClientCAPEM:  caPEM,
		ClientCAFile: caFile,
		AllowPeers:   allowPeers,
	}, nil
}

func (m *Manager) buildMLLPClientTLS(ctx context.Context, p *mllpClientTLSProps) (mllp.ClientTLSConfig, error) {
	if p == nil {
		return mllp.ClientTLSConfig{}, nil
	}
	if p.Enabled != nil && !*p.Enabled {
		return mllp.ClientTLSConfig{}, nil
	}
	if p.Enabled == nil && p.CARef == "" && p.CAFile == "" && p.ClientCertRef == "" && p.ClientCertFile == "" {
		return mllp.ClientTLSConfig{}, nil
	}
	caPEM, caFile, err := m.resolveTLSRef(ctx, defaultStr(p.CARef, p.CAFile))
	if err != nil {
		return mllp.ClientTLSConfig{}, fmt.Errorf("tls.ca_ref: %w", err)
	}
	var cCertPEM, cKeyPEM []byte
	var cCertFile, cKeyFile string
	if p.MTLSEnabled == nil || *p.MTLSEnabled {
		cCertPEM, cCertFile, err = m.resolveTLSRef(ctx, defaultStr(p.ClientCertRef, p.ClientCertFile))
		if err != nil {
			return mllp.ClientTLSConfig{}, fmt.Errorf("tls.client_cert_ref: %w", err)
		}
		cKeyPEM, cKeyFile, err = m.resolveTLSRef(ctx, defaultStr(p.ClientKeyRef, p.ClientKeyFile))
		if err != nil {
			return mllp.ClientTLSConfig{}, fmt.Errorf("tls.client_key_ref: %w", err)
		}
	}
	return mllp.ClientTLSConfig{
		Enabled:            true,
		CAPEM:              caPEM,
		CAFile:             caFile,
		ServerName:         strings.TrimSpace(p.ServerName),
		ClientCertPEM:      cCertPEM,
		ClientCertFile:     cCertFile,
		ClientKeyPEM:       cKeyPEM,
		ClientKeyFile:      cKeyFile,
		MinVersion:         p.MinVersion,
		MaxVersion:         p.MaxVersion,
		PinSHA256:          parsePinSHA256(p.PinSHA256),
		InsecureSkipVerify: p.InsecureSkipVerify,
		IUnderstand:        p.IUnderstand,
	}, nil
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
	case "db-reader":
		cfg, err := dbconn.ParseReaderConfig(n.Properties)
		if err != nil {
			return fmt.Errorf("db-reader %q properties: %w", n.ID, err)
		}
		if strings.TrimSpace(cfg.SQL) == "" {
			return nil // Virtual/unconfigured until SQL is provided
		}
		poller, err := dbconn.NewPoller(cfg, dbconn.OpenOptions{
			Connections:    m.connections,
			FlowID:         df.flow.ID,
			SecretResolver: m.secretResolver,
			Clock:          m.clk,
		}, func(ctx context.Context, payload []byte, meta map[string]string) error {
			_, _, enqErr := m.enqueueInbound(ctx, df, n, payload, meta, "ON_RECEIPT_STORED")
			return enqErr
		})
		if err != nil {
			return fmt.Errorf("db-reader %q: %w", n.ID, err)
		}
		df.mu.Lock()
		df.dbPollers = append(df.dbPollers, poller)
		df.mu.Unlock()
		poller.Start(runCtx)
		return nil
	case "http-listener":
		return m.startHTTPListenerNode(runCtx, df, n)
	case "soap-listener":
		return m.startSOAPListenerNode(runCtx, df, n)
	case "script", "script-source":
		var props struct {
			IntervalMs        int    `json:"interval_ms"`
			Language          string `json:"language"`
			Code              string `json:"code"`
			WaitForCompletion *bool  `json:"wait_for_completion"`
		}
		if len(n.Properties) > 0 {
			if err := json.Unmarshal(n.Properties, &props); err != nil {
				return fmt.Errorf("script-source %q properties: %w", n.ID, err)
			}
		}
		if strings.TrimSpace(props.Code) == "" {
			return nil // Virtual/unconfigured until script code is provided
		}
		interval := time.Duration(props.IntervalMs) * time.Millisecond
		if interval <= 0 {
			interval = 60 * time.Second
		}
		waitForCompletion := true
		if props.WaitForCompletion != nil {
			waitForCompletion = *props.WaitForCompletion
		}
		src := scriptconn.NewSource(df.flow.ID, n.ID, m.scriptCheckpoints, m.modReg)
		src.SetLanguage(effectiveScriptLang(df.def.ScriptLanguage, props.Language))
		if libs, err := m.publishedLibraries(runCtx); err == nil {
			src.SetLibraries(libs)
		}
		df.wg.Add(1)
		go func() {
			defer df.wg.Done()
			for {
				if runCtx.Err() != nil {
					return
				}
				if df.paused.Load() {
					t := time.NewTimer(100 * time.Millisecond)
					select {
					case <-runCtx.Done():
						t.Stop()
						return
					case <-t.C:
					}
					continue
				}
				pollRes, _ := src.PollOnceWithMeta(runCtx, props.Code, func(ctx context.Context, em scriptconn.EmittedMessage) error {
					if waitForCompletion {
						_, waitCh, enqErr := m.enqueueInbound(ctx, df, n, em.Payload, em.Meta, "AFTER_ALL_DESTINATIONS")
						if enqErr != nil {
							return enqErr
						}
						if waitCh != nil {
							t := time.NewTimer(30 * time.Second)
							select {
							case <-waitCh:
								t.Stop()
							case <-t.C:
							case <-ctx.Done():
								t.Stop()
								return ctx.Err()
							}
						}
						return nil
					}
					_, _, enqErr := m.enqueueInbound(ctx, df, n, em.Payload, em.Meta, "ON_RECEIPT_STORED")
					return enqErr
				})
				if runCtx.Err() != nil {
					return
				}
				sleepDur := interval
				if pollRes.NextInterval > 0 {
					sleepDur = pollRes.NextInterval
				}
				timer := time.NewTimer(sleepDur)
				select {
				case <-runCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}()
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
	tlsCfg, err := m.buildMLLPServerTLS(runCtx, props.TLS)
	if err != nil {
		return fmt.Errorf("input %q %w", n.ID, err)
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
		MaxConnsPerIP:  props.MaxConnsPerIP,
		MaxMessageSize: props.MaxMessageSize,
		IdleTimeout:    time.Duration(props.IdleTimeoutMs) * time.Millisecond,
		ReceiveTimeout: time.Duration(props.ReceiveTimeoutMs) * time.Millisecond,
		WriteTimeout:   time.Duration(props.WriteTimeoutMs) * time.Millisecond,
		ExpectACK:      props.ExpectACK,
		ACKMode:        mllp.ACKModePolicy(props.ACKMode),
		ACKErrorDetail: props.ACKErrorDetail,
		AllowedCIDRs:   props.AllowedCIDRs,
		TLS:            tlsCfg,
		Registry:       m.reg,
	})
	if err != nil {
		_ = netLn.Close()
		return err
	}
	df.mu.Lock()
	df.listeners = append(df.listeners, mllpLn)
	if df.listenersByID == nil {
		df.listenersByID = make(map[string]*mllp.Listener)
	}
	df.listenersByID[n.ID] = mllpLn
	df.mu.Unlock()

	ackPolicy := strings.ToUpper(defaultStr(props.ACKPolicy, "ON_RECEIPT_STORED"))
	disp := &flowDispatcher{mgr: m, df: df, inputNode: n, ackPolicy: ackPolicy}

	df.wg.Add(1)
	m.logger().Info("mllp connector listening", "flow_id", df.flow.ID, "node_id", n.ID, "listen", netLn.Addr().String(), "tls", tlsCfg.Enabled)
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
	case "db-writer":
		cfg, err := dbconn.ParseWriterConfig(n.Properties)
		if err != nil {
			return fmt.Errorf("db-writer %q properties: %w", n.ID, err)
		}
		if strings.TrimSpace(cfg.SQL) != "" {
			dw, err := dbconn.NewWriter(cfg, dbconn.OpenOptions{
				Connections:    m.connections,
				FlowID:         df.flow.ID,
				SecretResolver: m.secretResolver,
				Clock:          m.clk,
			})
			if err != nil {
				return fmt.Errorf("db-writer %q: %w", n.ID, err)
			}
			df.mu.Lock()
			df.dbWriters[n.ID] = dw
			df.mu.Unlock()
		}
	case "smtp-sender":
		cfg, err := smtpconn.ParseConfig(n.Properties)
		if err != nil {
			return fmt.Errorf("smtp-sender %q properties: %w", n.ID, err)
		}
		if strings.TrimSpace(cfg.Host) != "" || strings.TrimSpace(cfg.ConnectionProfile) != "" {
			ss, err := smtpconn.NewSender(cfg, smtpconn.SenderOptions{
				Connections:    m.connections,
				FlowID:         df.flow.ID,
				SecretResolver: m.secretResolver,
				Dialer:         m.smtpDialer,
				Clock:          m.clk,
			})
			if err != nil {
				return fmt.Errorf("smtp-sender %q: %w", n.ID, err)
			}
			df.mu.Lock()
			df.smtpSenders[n.ID] = ss
			df.mu.Unlock()
		}
	case "document-writer":
		cfg, err := docconn.ParseConfig(n.Properties)
		if err != nil {
			return fmt.Errorf("document-writer %q properties: %w", n.ID, err)
		}
		var fsys vfs.FS
		if cfg.Output == "file" || cfg.Output == "both" {
			fsys, err = m.vfsReg.Open(runCtx, cfg.VFS)
			if err != nil {
				return fmt.Errorf("document-writer %q open vfs: %w", n.ID, err)
			}
			df.mu.Lock()
			df.vfsClosers = append(df.vfsClosers, fsys)
			df.mu.Unlock()
		}
		dw, err := docconn.NewWriter(fsys, m.clk, cfg)
		if err != nil {
			return fmt.Errorf("document-writer %q: %w", n.ID, err)
		}
		df.mu.Lock()
		df.docWriters[n.ID] = dw
		df.mu.Unlock()
	case "mllp":
		var props mllpOutputProps
		if len(n.Properties) > 0 {
			if err := json.Unmarshal(n.Properties, &props); err != nil {
				return fmt.Errorf("output %q properties: %w", n.ID, err)
			}
		}
		if props.Host != "" && props.Port > 0 {
			tlsCfg, err := m.buildMLLPClientTLS(runCtx, props.TLS)
			if err != nil {
				return fmt.Errorf("output %q %w", n.ID, err)
			}
			snd, err := mllp.NewSender(mllp.SenderConfig{
				FlowID:          df.flow.ID,
				ConnectorName:   n.ID,
				Address:         net.JoinHostPort(props.Host, fmt.Sprintf("%d", props.Port)),
				MaxMessageSize:  props.MaxMessageSize,
				KeepConnection:  props.KeepConnection,
				IdleClose:       time.Duration(props.IdleCloseMs) * time.Millisecond,
				ConnectTimeout:  time.Duration(props.ConnectTimeout) * time.Millisecond,
				WriteTimeout:    time.Duration(props.WriteTimeoutMs) * time.Millisecond,
				ResponseTimeout: time.Duration(props.ResponseTimeout) * time.Millisecond,
				ExpectACK:       props.ExpectACK,
				ACKCorrelation:  props.ACKCorrelation,
				OnAE:            mllp.AckOutcomePolicy(props.OnAE),
				OnAR:            mllp.AckOutcomePolicy(props.OnAR),
				OnGarbageACK:    mllp.AckOutcomePolicy(props.OnGarbageACK),
				TLS:             tlsCfg,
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
			return mllp.DispatchResult{Accepted: false, ACK: notice.ackBytes}, notice.err
		}
		return mllp.DispatchResult{Accepted: notice.accepted, ACK: notice.ackBytes}, nil
	case <-time.After(timeout):
		return mllp.DispatchResult{}, errors.New("processing timeout")
	case <-ctx.Done():
		return mllp.DispatchResult{}, ctx.Err()
	}
}

func isPollerInputType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "file", "db-reader", "script", "script-source":
		return true
	default:
		return false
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

func (m *Manager) loadStdServerTLS(ctx context.Context, p *mllpServerTLSProps) (*tls.Config, error) {
	if p == nil || (p.Enabled != nil && !*p.Enabled) {
		return nil, nil
	}
	if p.Enabled == nil && p.CertRef == "" && p.CertFile == "" && p.KeyRef == "" && p.KeyFile == "" {
		return nil, nil
	}
	certPEM, certFile, err := m.resolveTLSRef(ctx, defaultStr(p.CertRef, p.CertFile))
	if err != nil {
		return nil, fmt.Errorf("tls.cert_ref: %w", err)
	}
	keyPEM, keyFile, err := m.resolveTLSRef(ctx, defaultStr(p.KeyRef, p.KeyFile))
	if err != nil {
		return nil, fmt.Errorf("tls.key_ref: %w", err)
	}
	if len(certPEM) == 0 && certFile != "" {
		certPEM, err = os.ReadFile(certFile) // #nosec G304 -- operator-configured TLS certificate file path
		if err != nil {
			return nil, fmt.Errorf("read tls.cert_file: %w", err)
		}
	}
	if len(keyPEM) == 0 && keyFile != "" {
		keyPEM, err = os.ReadFile(keyFile) // #nosec G304 -- operator-configured TLS key file path
		if err != nil {
			return nil, fmt.Errorf("read tls.key_file: %w", err)
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load server TLS keypair: %w", err)
	}
	minVer := uint16(tls.VersionTLS12)
	if strings.TrimSpace(p.MinVersion) == "1.3" {
		minVer = tls.VersionTLS13
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   minVer,
	}
	switch strings.ToLower(strings.TrimSpace(p.ClientAuth)) {
	case "request":
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	case "require":
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if cfg.ClientAuth != tls.NoClientCert {
		caPEM, caFile, err := m.resolveTLSRef(ctx, defaultStr(p.ClientCARef, p.ClientCAFile))
		if err != nil {
			return nil, fmt.Errorf("tls.client_ca_ref: %w", err)
		}
		if len(caPEM) == 0 && caFile != "" {
			caPEM, err = os.ReadFile(caFile) // #nosec G304 -- operator-configured TLS CA file path
			if err != nil {
				return nil, fmt.Errorf("read tls.client_ca_file: %w", err)
			}
		}
		if len(caPEM) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, errors.New("parse tls.client_ca_ref PEM failed")
			}
			cfg.ClientCAs = pool
		}
	}
	return cfg, nil
}

func (m *Manager) resolveSecretValue(ctx context.Context, raw string) (string, error) {
	pemBytes, _, err := m.resolveTLSRef(ctx, raw)
	if err != nil {
		return "", err
	}
	if len(pemBytes) > 0 {
		return string(pemBytes), nil
	}
	return "", nil
}

func (m *Manager) startHTTPListenerNode(runCtx context.Context, df *deployedFlow, n flows.Node) error {
	var props struct {
		ListenAddress        string              `json:"listen_address"`
		Port                 int                 `json:"port"`
		BasePath             string              `json:"base_path"`
		AllowedMethods       string              `json:"allowed_methods"`
		MaxBodyBytes         int64               `json:"max_body_bytes"`
		ReceiveTimeoutMs     int                 `json:"receive_timeout_ms"`
		AuthType             string              `json:"auth_type"`
		TokenRef             string              `json:"token_ref"`
		Username             string              `json:"username"`
		PasswordRef          string              `json:"password_ref"`
		HMACHeader           string              `json:"hmac_header"`
		HMACSecretRef        string              `json:"hmac_secret_ref"`
		RequireHMACTimestamp bool                `json:"require_hmac_timestamp"`
		ResponseContentType  string              `json:"response_content_type"`
		ResponseStatusCode   int                 `json:"response_status_code"`
		TLS                  *mllpServerTLSProps `json:"tls,omitempty"`
	}
	if len(n.Properties) > 0 {
		if err := json.Unmarshal(n.Properties, &props); err != nil {
			return fmt.Errorf("http-listener %q properties: %w", n.ID, err)
		}
	}
	if props.Port <= 0 {
		return nil // Virtual input driven via SubmitMessage
	}
	token, err := m.resolveSecretValue(runCtx, props.TokenRef)
	if err != nil {
		return fmt.Errorf("http-listener %q token_ref: %w", n.ID, err)
	}
	password, err := m.resolveSecretValue(runCtx, props.PasswordRef)
	if err != nil {
		return fmt.Errorf("http-listener %q password_ref: %w", n.ID, err)
	}
	hmacSecret, err := m.resolveSecretValue(runCtx, props.HMACSecretRef)
	if err != nil {
		return fmt.Errorf("http-listener %q hmac_secret_ref: %w", n.ID, err)
	}
	var methods []string
	for _, tok := range strings.Split(props.AllowedMethods, ",") {
		if meth := strings.ToUpper(strings.TrimSpace(tok)); meth != "" {
			methods = append(methods, meth)
		}
	}
	ln := httpconn.NewListener(httpconn.ListenerConfig{
		AllowedMethods:       methods,
		AuthType:             httpx.AuthType(strings.ToLower(strings.TrimSpace(props.AuthType))),
		Token:                token,
		Username:             props.Username,
		Password:             password,
		HMACHeader:           props.HMACHeader,
		HMACSecret:           hmacSecret,
		RequireHMACTimestamp: props.RequireHMACTimestamp,
		MaxBodyBytes:         props.MaxBodyBytes,
		Clock:                m.clk,
	}, func(ctx context.Context, body []byte, meta map[string]string) (int, []byte, string, error) {
		if df.paused.Load() {
			return http.StatusServiceUnavailable, []byte("flow paused"), "text/plain", nil
		}
		_, _, err := m.enqueueInbound(ctx, df, n, body, meta, "ON_RECEIPT_STORED")
		if err != nil {
			return http.StatusBadGateway, nil, "", err
		}
		code := props.ResponseStatusCode
		if code <= 0 {
			code = http.StatusAccepted
		}
		ct := defaultStr(props.ResponseContentType, "application/json")
		return code, []byte(`{"status":"accepted"}`), ct, nil
	})
	mux := http.NewServeMux()
	basePath := defaultStr(props.BasePath, "/ingest")
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	mux.Handle(basePath, ln)
	if !strings.HasSuffix(basePath, "/") {
		mux.Handle(basePath+"/", ln)
	}
	return m.serveHTTPNode(runCtx, df, n.ID, defaultStr(props.ListenAddress, "127.0.0.1"), props.Port, props.ReceiveTimeoutMs, props.TLS, mux)
}

func (m *Manager) startSOAPListenerNode(runCtx context.Context, df *deployedFlow, n flows.Node) error {
	var props struct {
		ListenAddress     string              `json:"listen_address"`
		Port              int                 `json:"port"`
		BasePath          string              `json:"base_path"`
		MaxBodyBytes      int64               `json:"max_body_bytes"`
		WSDLDocument      string              `json:"wsdl_document"`
		WSSecurityEnabled bool                `json:"ws_security_enabled"`
		WSUsername        string              `json:"ws_username"`
		WSPasswordRef     string              `json:"ws_password_ref"`
		WSRequireDigest   bool                `json:"ws_require_digest"`
		TLS               *mllpServerTLSProps `json:"tls,omitempty"`
	}
	if len(n.Properties) > 0 {
		if err := json.Unmarshal(n.Properties, &props); err != nil {
			return fmt.Errorf("soap-listener %q properties: %w", n.ID, err)
		}
	}
	if props.Port <= 0 {
		return nil // Virtual input driven via SubmitMessage
	}
	var users map[string]string
	if props.WSSecurityEnabled && strings.TrimSpace(props.WSUsername) != "" {
		pw, err := m.resolveSecretValue(runCtx, props.WSPasswordRef)
		if err != nil {
			return fmt.Errorf("soap-listener %q ws_password_ref: %w", n.ID, err)
		}
		users = map[string]string{strings.TrimSpace(props.WSUsername): pw}
	}
	ln := httpconn.NewSOAPListener(httpconn.SOAPListenerConfig{
		MaxBodyBytes:  props.MaxBodyBytes,
		WSDLDocument:  []byte(props.WSDLDocument),
		Users:         users,
		RequireDigest: props.WSRequireDigest,
		Clock:         m.clk,
	}, func(ctx context.Context, req httpconn.SOAPRequest) ([]byte, error) {
		if df.paused.Load() {
			return nil, errors.New("flow paused")
		}
		meta := map[string]string{
			"soap_version":   req.SOAPVersion,
			"soap_action":    req.Action,
			"soap_operation": req.Operation,
		}
		_, _, err := m.enqueueInbound(ctx, df, n, req.BodyXML, meta, "ON_RECEIPT_STORED")
		if err != nil {
			return nil, err
		}
		return []byte(`<Ack xmlns="urn:joy-connect">OK</Ack>`), nil
	})
	mux := http.NewServeMux()
	basePath := defaultStr(props.BasePath, "/soap")
	if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}
	mux.Handle(basePath, ln)
	return m.serveHTTPNode(runCtx, df, n.ID, defaultStr(props.ListenAddress, "127.0.0.1"), props.Port, 30000, props.TLS, mux)
}

func (m *Manager) serveHTTPNode(runCtx context.Context, df *deployedFlow, nodeID, listenAddr string, port, readTimeoutMs int, tlsProps *mllpServerTLSProps, handler http.Handler) error {
	tlsCfg, err := m.loadStdServerTLS(runCtx, tlsProps)
	if err != nil {
		return fmt.Errorf("input %q %w", nodeID, err)
	}
	addr := net.JoinHostPort(listenAddr, fmt.Sprintf("%d", port))
	netLn, err := m.listenFn("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %q on %s: %w", nodeID, addr, err)
	}
	if tlsCfg != nil {
		netLn = tls.NewListener(netLn, tlsCfg)
	}
	readTimeout := 30 * time.Second
	if readTimeoutMs > 0 {
		readTimeout = time.Duration(readTimeoutMs) * time.Millisecond
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	df.mu.Lock()
	df.httpServers = append(df.httpServers, srv)
	df.mu.Unlock()
	df.wg.Add(1)
	m.logger().Info("http connector listening", "flow_id", df.flow.ID, "node_id", nodeID, "listen", netLn.Addr().String(), "tls", tlsCfg != nil)
	go func() {
		defer df.wg.Done()
		_ = srv.Serve(netLn)
	}()
	return nil
}

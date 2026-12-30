// SPDX-License-Identifier: MPL-2.0

// Package script provides a pooled, sandboxed Lua 5.1 execution engine
// backed by github.com/yuin/gopher-lua conforming to docs/spec/script.md.
package script

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonboulle/clockwork"
	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/parse"
)

// Language constants supported by Joy Connect scripts.
const (
	LangLua = "lua"
	LangJS  = "javascript"
)

// NormalizeLanguage normalizes script language identifiers to "lua" or "javascript".
func NormalizeLanguage(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "js", "javascript":
		return LangJS
	default:
		return LangLua
	}
}

// Kind identifies a Joy Connect script entry-point contract.
type Kind string

const (
	KindFilter              Kind = "filter"
	KindTransformer         Kind = "transformer"
	KindResponseTransformer Kind = "response_transformer"
	KindPreprocessor        Kind = "preprocessor"
	KindPostprocessor       Kind = "postprocessor"
	KindDeploy              Kind = "deploy"
	KindUndeploy            Kind = "undeploy"
	KindAckBuilder          Kind = "ack_builder"
)

// ErrKind classifies script failures (docs/spec/script.md §9).
type ErrKind string

const (
	ErrSyntax   ErrKind = "Syntax"
	ErrRuntime  ErrKind = "Runtime"
	ErrTimeout  ErrKind = "Timeout"
	ErrLimit    ErrKind = "Limit"
	ErrAPI      ErrKind = "API"
	ErrInternal ErrKind = "Internal"
	ErrBusy     ErrKind = "Busy"
	ErrDeploy   ErrKind = "Deploy"
)

// Error represents a structured script compilation or execution failure.
type Error struct {
	Kind    ErrKind
	Script  string
	Line    int
	Message string
	Trace   string
	Cause   error
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s error in %s:%d: %s", e.Kind, e.Script, e.Line, e.Message)
	}
	if e.Script != "" {
		return fmt.Sprintf("%s error in %s: %s", e.Kind, e.Script, e.Message)
	}
	return fmt.Sprintf("%s error: %s", e.Kind, e.Message)
}

func (e *Error) Unwrap() error { return e.Cause }

// Source describes a Lua or JavaScript script and attached Code Template libraries.
type Source struct {
	ID        string
	Name      string
	Version   string
	Kind      Kind
	Language  string `json:"language,omitempty"`
	Code      string
	Libraries map[string]LibrarySource
}

// LibrarySource holds an attached Lua or JavaScript library chunk exposed via `require("lib.name")`.
type LibrarySource struct {
	Name     string
	Version  string
	Language string `json:"language,omitempty"`
	Code     string
}

// JSFunc is a build-tag-free host function callable from JS runtimes.
type JSFunc func(args ...any) (any, error)

func filterLibrariesForLanguage(libs map[string]LibrarySource, lang string) map[string]LibrarySource {
	if len(libs) == 0 {
		return nil
	}
	want := NormalizeLanguage(lang)
	out := make(map[string]LibrarySource, len(libs))
	for name, lib := range libs {
		if NormalizeLanguage(lib.Language) == want {
			out[name] = lib
		}
	}
	return out
}

// Limits enforces per-invocation safety caps (docs/spec/script.md §8).
type Limits struct {
	Timeout            time.Duration
	CallStackSize      int
	RegistryMaxSize    int
	MaxStringBytes     int
	MaxPatternBytes    int
	MaxPatternSubject  int
	MaxPatternSteps    int
	MaxRegexpSubject   int
	MaxTableElements   int
	MaxJSONDepth       int
	MaxJSONBytes       int
	MaxOutputBytes     int
	MaxLogLines        int
	MaxLogLineBytes    int
	MaxMetadataSets    int
	MaxMapValueBytes   int
	MaxGlobalFlowBytes int
	MaxGlobalBytes     int
}

// DefaultLimits returns SPEC/script.md §8 defaults.
func DefaultLimits() Limits {
	return Limits{
		Timeout:            5 * time.Second,
		CallStackSize:      200,
		RegistryMaxSize:    1 << 20,
		MaxStringBytes:     16 << 20,
		MaxPatternBytes:    256,
		MaxPatternSubject:  1 << 20,
		MaxPatternSteps:    100_000,
		MaxRegexpSubject:   16 << 20,
		MaxTableElements:   1_000_000,
		MaxJSONDepth:       64,
		MaxJSONBytes:       32 << 20,
		MaxOutputBytes:     16 << 20,
		MaxLogLines:        100,
		MaxLogLineBytes:    4096,
		MaxMetadataSets:    256,
		MaxMapValueBytes:   65536,
		MaxGlobalFlowBytes: 16 << 20,
		MaxGlobalBytes:     64 << 20,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	if l.CallStackSize <= 0 {
		l.CallStackSize = d.CallStackSize
	}
	if l.RegistryMaxSize <= 0 {
		l.RegistryMaxSize = d.RegistryMaxSize
	}
	if l.MaxStringBytes <= 0 {
		l.MaxStringBytes = d.MaxStringBytes
	}
	if l.MaxPatternBytes <= 0 {
		l.MaxPatternBytes = d.MaxPatternBytes
	}
	if l.MaxPatternSubject <= 0 {
		l.MaxPatternSubject = d.MaxPatternSubject
	}
	if l.MaxPatternSteps <= 0 {
		l.MaxPatternSteps = d.MaxPatternSteps
	}
	if l.MaxRegexpSubject <= 0 {
		l.MaxRegexpSubject = d.MaxRegexpSubject
	}
	if l.MaxTableElements <= 0 {
		l.MaxTableElements = d.MaxTableElements
	}
	if l.MaxJSONDepth <= 0 {
		l.MaxJSONDepth = d.MaxJSONDepth
	}
	if l.MaxJSONBytes <= 0 {
		l.MaxJSONBytes = d.MaxJSONBytes
	}
	if l.MaxOutputBytes <= 0 {
		l.MaxOutputBytes = d.MaxOutputBytes
	}
	if l.MaxLogLines <= 0 {
		l.MaxLogLines = d.MaxLogLines
	}
	if l.MaxLogLineBytes <= 0 {
		l.MaxLogLineBytes = d.MaxLogLineBytes
	}
	if l.MaxMetadataSets <= 0 {
		l.MaxMetadataSets = d.MaxMetadataSets
	}
	if l.MaxMapValueBytes <= 0 {
		l.MaxMapValueBytes = d.MaxMapValueBytes
	}
	if l.MaxGlobalFlowBytes <= 0 {
		l.MaxGlobalFlowBytes = d.MaxGlobalFlowBytes
	}
	if l.MaxGlobalBytes <= 0 {
		l.MaxGlobalBytes = d.MaxGlobalBytes
	}
	return l
}

// PoolOptions configures per-script VM pooling.
type PoolOptions struct {
	MaxVMs         int
	AcquireWait    time.Duration
	RecycleAfter   int
	ProtoCacheSize int
}

func (p PoolOptions) withDefaults() PoolOptions {
	if p.MaxVMs <= 0 {
		p.MaxVMs = 8
	}
	if p.AcquireWait <= 0 {
		p.AcquireWait = 2 * time.Second
	}
	if p.RecycleAfter <= 0 {
		p.RecycleAfter = 10_000
	}
	if p.ProtoCacheSize <= 0 {
		p.ProtoCacheSize = 256
	}
	return p
}

// MetadataType declares typed column semantics for ctx.metadata:set.
type MetadataType string

const (
	MetaString    MetadataType = "string"
	MetaInt       MetadataType = "int"
	MetaDouble    MetadataType = "double"
	MetaBool      MetadataType = "bool"
	MetaTimestamp MetadataType = "timestamp"
)

// MetadataSchema maps declared flow column names to MetadataType.
type MetadataSchema map[string]MetadataType

// MapBackend abstracts shared map operations across in-process and sandboxed runs.
type MapBackend interface {
	Get(key string) (any, bool)
	Set(key string, val any) error
	Delete(key string)
	Has(key string) bool
	Keys() []string
}

// SharedMap is a thread-safe, byte-bounded JSON map backing global_map / global_flow_map.
type SharedMap struct {
	mu          sync.RWMutex
	entries     map[string]string // serialized JSON bytes
	totalBytes  int
	maxTotal    int
	maxPerValue int
}

// NewSharedMap creates a bounded thread-safe SharedMap.
func NewSharedMap(maxTotalBytes, maxPerValueBytes int) *SharedMap {
	if maxTotalBytes <= 0 {
		maxTotalBytes = 64 << 20
	}
	if maxPerValueBytes <= 0 {
		maxPerValueBytes = 65536
	}
	return &SharedMap{
		entries:     make(map[string]string),
		maxTotal:    maxTotalBytes,
		maxPerValue: maxPerValueBytes,
	}
}

func (m *SharedMap) Get(key string) (any, bool) {
	m.mu.RLock()
	raw, ok := m.entries[key]
	m.mu.RUnlock()
	if !ok {
		return nil, false
	}
	var val any
	dec := stdjson.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&val); err != nil {
		return nil, false
	}
	return val, true
}

func (m *SharedMap) Set(key string, val any) error {
	if len(key) > 256 {
		return errors.New("map key exceeds 256 bytes")
	}
	rawBytes, err := stdjson.Marshal(val)
	if err != nil {
		return err
	}
	if len(rawBytes) > m.maxPerValue {
		return fmt.Errorf("map value exceeds %d bytes", m.maxPerValue)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prevLen := len(m.entries[key])
	newTotal := m.totalBytes - prevLen + len(rawBytes)
	if _, existed := m.entries[key]; !existed {
		newTotal += len(key)
	}
	if newTotal > m.maxTotal {
		return fmt.Errorf("shared map memory cap %d bytes exceeded", m.maxTotal)
	}
	m.entries[key] = string(rawBytes)
	m.totalBytes = newTotal
	return nil
}

func (m *SharedMap) Delete(key string) {
	m.mu.Lock()
	if prev, ok := m.entries[key]; ok {
		m.totalBytes -= len(key) + len(prev)
		delete(m.entries, key)
	}
	m.mu.Unlock()
}

func (m *SharedMap) Has(key string) bool {
	m.mu.RLock()
	_, ok := m.entries[key]
	m.mu.RUnlock()
	return ok
}

func (m *SharedMap) Keys() []string {
	m.mu.RLock()
	out := make([]string, 0, len(m.entries))
	for k := range m.entries {
		out = append(out, k)
	}
	m.mu.RUnlock()
	sort.Strings(out)
	return out
}

// LogEntry records one invocation log line from ctx.log.
type LogEntry struct {
	Level   string
	Message string
	Time    time.Time
}

// LookupStore swaps immutable in-memory lookup tables atomically.
type LookupStore struct {
	tables atomic.Pointer[map[string]map[string]string]
}

// NewLookupStore initializes an empty atomic LookupStore.
func NewLookupStore() *LookupStore {
	s := &LookupStore{}
	empty := make(map[string]map[string]string)
	s.tables.Store(&empty)
	return s
}

// Swap atomically replaces all lookup tables with a defensive copy.
func (s *LookupStore) Swap(tables map[string]map[string]string) {
	cp := make(map[string]map[string]string, len(tables))
	for name, kv := range tables {
		m := make(map[string]string, len(kv))
		for k, v := range kv {
			m[k] = v
		}
		cp[name] = m
	}
	s.tables.Store(&cp)
}

func (s *LookupStore) getTable(name string) (map[string]string, bool) {
	if s == nil {
		return nil, false
	}
	ptr := s.tables.Load()
	if ptr == nil {
		return nil, false
	}
	t, ok := (*ptr)[name]
	return t, ok
}

// Snapshot returns a read-only reference map of current lookup tables.
func (s *LookupStore) Snapshot() map[string]map[string]string {
	if s == nil {
		return nil
	}
	ptr := s.tables.Load()
	if ptr == nil || len(*ptr) == 0 {
		return nil
	}
	out := make(map[string]map[string]string, len(*ptr))
	for k, v := range *ptr {
		out[k] = v
	}
	return out
}

// CleanupList collects per-invocation cleanup hooks (e.g. closing DB handles) executed on script exit.
type CleanupList struct {
	mu  sync.Mutex
	fns []func()
}

// Add registers fn to run when the invocation completes. Safe to call on a nil receiver.
func (c *CleanupList) Add(fn func()) {
	if c == nil || fn == nil {
		return
	}
	c.mu.Lock()
	c.fns = append(c.fns, fn)
	c.mu.Unlock()
}

// Run executes all registered cleanup hooks in LIFO order and clears the list. Safe on nil receiver.
func (c *CleanupList) Run() {
	if c == nil {
		return
	}
	c.mu.Lock()
	fns := c.fns
	c.fns = nil
	c.mu.Unlock()
	for i := len(fns) - 1; i >= 0; i-- {
		fns[i]()
	}
}

// Input carries per-invocation message, maps, and metadata schema to Run.
type Input struct {
	MessageID         int64
	ConnectorID       int64
	FlowID            string
	FlowName          string
	ConnectorName     string
	ReceivedAt        time.Time
	InboundType       string
	OutboundType      string
	Document          any // datatype.Document, *hl7v2.Message, *json.Document, *xml.Document, string
	RawString         string
	RespStatus        string
	RespText          string
	AckCode           string
	AckText           string
	SourceMap         map[string]any
	FlowMap           map[string]any
	ConnectorMap      map[string]any
	ResponseMap       map[string]string
	ConfigMap         map[string]any
	GlobalFlowMap     *SharedMap
	GlobalMap         *SharedMap
	GlobalFlowBackend MapBackend // optional proxy backend overriding GlobalFlowMap
	GlobalBackend     MapBackend // optional proxy backend overriding GlobalMap
	DisableGlobalMap  bool
	DryRun            bool
	MetadataSchema    MetadataSchema
	Limits            *Limits
	ExtContext        any          // opaque extension context passed to ExtraInvocationInstaller
	Cleanup           *CleanupList // optional per-invocation cleanup hooks run on exit
	PanicHook         func()       // optional test hook to simulate binding Go panic
}

// Output captures mutated documents/maps/metadata/logs from a single script invocation.
type Output struct {
	Accepted       bool // for filter
	Document       any  // mutated/returned datatype.Document or nil
	RawOutput      []byte
	RawString      string
	HasRawString   bool
	ResponseStatus string // "SENT" | "QUEUED" | "ERROR"
	Metadata       map[string]any
	FlowMap        map[string]any
	ConnectorMap   map[string]any
	Logs           []LogEntry
}

// EngineOptions configures the Lua engine, limits, pooling, clock, and lookup tables.
type EngineOptions struct {
	Limits                   Limits
	Pool                     PoolOptions
	Clock                    clockwork.Clock
	Lookups                  *LookupStore
	SandboxMode              string // "" | "inprocess" | "wasm" | "subprocess"
	MaxMemoryMB              int    // hard memory ceiling in MiB for WASM/subprocess sandboxes (default 64)
	WorkerBinary             string // subprocess worker binary path (defaults to current executable)
	ExtraBaseInstaller       func(L *lua.LState, base *lua.LTable)
	ExtraInvocationInstaller func(L *lua.LState, env *lua.LTable, in Input)
	ExtraJSInstaller         func(setGlobal func(name string, val any))
}

type scriptSandbox interface {
	Run(ctx context.Context, comp *Compiled, in Input) (Output, error)
	RunDebug(ctx context.Context, req DebugRunRequest) (Output, error)
	Close() error
}

// Compiled represents a validated, proto-cached script bound to its VM pool.
type Compiled struct {
	engine  *Engine
	source  Source
	hash    string
	proto   *lua.FunctionProto
	libs    map[string]*lua.FunctionProto
	js      *jsCompiled
	entry   string
	pool    chan *pooledVM
	sem     chan struct{}
	closed  atomic.Bool
	maxUses int
}

type pooledVM struct {
	L         *lua.LState
	base      *lua.LTable
	loadedLib map[string]lua.LValue
	uses      int
}

// Engine compiles, caches, pools, and runs sandboxed Lua scripts.
type Engine struct {
	opts       EngineOptions
	limits     Limits
	poolOpts   PoolOptions
	clock      clockwork.Clock
	lookups    *LookupStore
	sandbox    scriptSandbox
	sandboxErr error
	cacheMu    sync.Mutex
	cache      map[string]*list.Element
	cacheLRU   *list.List
}

type cacheEntry struct {
	key      string
	compiled *Compiled
}

// NewEngine creates a script Engine.
func NewEngine(opts EngineOptions) *Engine {
	clk := opts.Clock
	if clk == nil {
		clk = clockwork.NewRealClock()
	}
	lookups := opts.Lookups
	if lookups == nil {
		lookups = NewLookupStore()
	}
	e := &Engine{
		opts:     opts,
		limits:   opts.Limits.withDefaults(),
		poolOpts: opts.Pool.withDefaults(),
		clock:    clk,
		lookups:  lookups,
		cache:    make(map[string]*list.Element),
		cacheLRU: list.New(),
	}
	e.sandbox, e.sandboxErr = initSandbox(opts, e)
	return e
}

// Close releases pooled VMs and any configured WASM or subprocess sandbox resources.
func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.cacheMu.Lock()
	var compiled []*Compiled
	for _, el := range e.cache {
		compiled = append(compiled, el.Value.(cacheEntry).compiled)
	}
	e.cache = make(map[string]*list.Element)
	e.cacheLRU.Init()
	e.cacheMu.Unlock()
	for _, c := range compiled {
		c.Close()
	}
	if e.sandbox != nil {
		return e.sandbox.Close()
	}
	return nil
}

func entryPointName(kind Kind) (string, error) {
	switch kind {
	case KindFilter:
		return "filter", nil
	case KindTransformer:
		return "transform", nil
	case KindResponseTransformer:
		return "transform_response", nil
	case KindPreprocessor:
		return "preprocess", nil
	case KindPostprocessor:
		return "postprocess", nil
	case KindDeploy:
		return "on_deploy", nil
	case KindUndeploy:
		return "on_undeploy", nil
	case KindAckBuilder:
		return "build_ack", nil
	default:
		return "", fmt.Errorf("unknown script kind %q", kind)
	}
}

func computeSourceHash(src Source) string {
	h := sha256.New()
	lang := NormalizeLanguage(src.Language)
	fmt.Fprintf(h, "%s:%s:%s:%s:%s\n", lang, src.Kind, src.Name, src.Version, src.Code)
	libs := filterLibrariesForLanguage(src.Libraries, lang)
	names := make([]string, 0, len(libs))
	for k := range libs {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		lib := libs[k]
		fmt.Fprintf(h, "lib:%s:%s:%s:%s\n", NormalizeLanguage(lib.Language), lib.Name, lib.Version, lib.Code)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func compileProto(name, code string) (*lua.FunctionProto, error) {
	chunk, err := parse.Parse(strings.NewReader(code), name)
	if err != nil {
		line := 0
		var pe *parse.Error
		if errors.As(err, &pe) {
			line = pe.Pos.Line
		}
		return nil, &Error{Kind: ErrSyntax, Script: name, Line: line, Message: err.Error(), Cause: err}
	}
	proto, err := lua.Compile(chunk, name)
	if err != nil {
		return nil, &Error{Kind: ErrSyntax, Script: name, Message: err.Error(), Cause: err}
	}
	return proto, nil
}

// Compile compiles src (plus attached libraries), caches the bytecode proto, and verifies entry points.
func (e *Engine) Compile(_ context.Context, src Source) (*Compiled, error) {
	entry, err := entryPointName(src.Kind)
	if err != nil {
		return nil, &Error{Kind: ErrDeploy, Script: src.Name, Message: err.Error(), Cause: err}
	}
	hash := computeSourceHash(src)

	e.cacheMu.Lock()
	if el, ok := e.cache[hash]; ok {
		e.cacheLRU.MoveToFront(el)
		comp := el.Value.(cacheEntry).compiled
		e.cacheMu.Unlock()
		return comp, nil
	}
	e.cacheMu.Unlock()

	var comp *Compiled
	if NormalizeLanguage(src.Language) == LangJS {
		comp, err = e.compileJS(src, entry, hash)
		if err != nil {
			return nil, err
		}
	} else {
		proto, err := compileProto(src.Name, src.Code)
		if err != nil {
			return nil, err
		}
		luaLibs := filterLibrariesForLanguage(src.Libraries, LangLua)
		libProtos := make(map[string]*lua.FunctionProto, len(luaLibs))
		for libName, libSrc := range luaLibs {
			lp, err := compileProto(libName, libSrc.Code)
			if err != nil {
				return nil, err
			}
			libProtos[libName] = lp
		}

		comp = &Compiled{
			engine:  e,
			source:  src,
			hash:    hash,
			proto:   proto,
			libs:    libProtos,
			entry:   entry,
			pool:    make(chan *pooledVM, e.poolOpts.MaxVMs),
			sem:     make(chan struct{}, e.poolOpts.MaxVMs),
			maxUses: e.poolOpts.RecycleAfter,
		}

		// Verify entry point in a definition-only sandbox VM
		if err := e.verifyEntryPoint(comp); err != nil {
			return nil, err
		}
	}

	e.cacheMu.Lock()
	if el, ok := e.cache[hash]; ok {
		e.cacheLRU.MoveToFront(el)
		existing := el.Value.(cacheEntry).compiled
		e.cacheMu.Unlock()
		return existing, nil
	}
	el := e.cacheLRU.PushFront(cacheEntry{key: hash, compiled: comp})
	e.cache[hash] = el
	for len(e.cache) > e.poolOpts.ProtoCacheSize {
		back := e.cacheLRU.Back()
		if back == nil {
			break
		}
		ce := e.cacheLRU.Remove(back).(cacheEntry)
		delete(e.cache, ce.key)
	}
	e.cacheMu.Unlock()

	return comp, nil
}

// Hash returns the content+libraries cache digest of compiled script.
func (c *Compiled) Hash() string { return c.hash }

// Close drains and closes all pooled VMs for c.
func (c *Compiled) Close() {
	if c.closed.Swap(true) {
		return
	}
	if c.js != nil {
		c.js.close()
	}
	if c.pool == nil {
		return
	}
	for {
		select {
		case vm := <-c.pool:
			vm.L.Close()
		default:
			return
		}
	}
}

func (e *Engine) verifyEntryPoint(comp *Compiled) (retErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			retErr = &Error{
				Kind:    ErrInternal,
				Script:  comp.source.Name,
				Message: fmt.Sprintf("internal panic: %v", rec),
			}
		}
	}()
	vm := e.newVM(comp, e.limits)
	defer vm.L.Close()

	runCtx, cancel := context.WithTimeout(context.Background(), e.limits.Timeout)
	defer cancel()
	vm.L.SetContext(runCtx)

	env := e.newInvocationEnv(vm, comp, e.limits, nil)
	fn := vm.L.NewFunctionFromProto(comp.proto)
	vm.L.SetFEnv(fn, env)
	if err := vm.L.CallByParam(lua.P{Fn: fn, NRet: 0, Protect: true}); err != nil {
		return e.classifyLuaErr(comp.source.Name, err)
	}
	entryVal := env.RawGetString(comp.entry)
	if entryVal.Type() != lua.LTFunction {
		return &Error{
			Kind:    ErrDeploy,
			Script:  comp.source.Name,
			Message: fmt.Sprintf("missing entry-point function %q", comp.entry),
		}
	}
	return nil
}

func (c *Compiled) acquire(ctx context.Context, lim Limits) (*pooledVM, error) {
	waitTimer := time.NewTimer(c.engine.poolOpts.AcquireWait)
	defer waitTimer.Stop()

	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, &Error{Kind: ErrTimeout, Script: c.source.Name, Message: "cancelled while waiting for VM", Cause: ctx.Err()}
	case <-waitTimer.C:
		return nil, &Error{Kind: ErrBusy, Script: c.source.Name, Message: "VM pool busy"}
	}

	select {
	case vm := <-c.pool:
		return vm, nil
	default:
		return c.engine.newVM(c, lim), nil
	}
}

func (c *Compiled) release(vm *pooledVM, discard bool) {
	if vm != nil {
		vm.uses++
		if discard || vm.uses >= c.maxUses || c.closed.Load() {
			vm.L.Close()
		} else {
			vm.L.SetContext(context.Background())
			select {
			case c.pool <- vm:
			default:
				vm.L.Close()
			}
		}
	}
	<-c.sem
}

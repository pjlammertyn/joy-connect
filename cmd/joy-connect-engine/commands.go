// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/api"
	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/cluster"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/engine"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/search"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
	"github.com/pjlammertyn/joy-connect/internal/version"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

func runServe(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if err := hardenProcess(); err != nil {
		fmt.Fprintf(stderr, "process hardening failed: %v\n", err)
		return 1
	}

	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}

	if err := prepareConfinedDataDir(cfg.Storage.DataDir); err != nil {
		fmt.Fprintf(stderr, "storage data_dir check failed: %v\n", err)
		return 1
	}

	ring, err := loadMasterKeyRing(opts.ctx, cfg, opts.lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "secrets key error: %v\n", err)
		return 1
	}

	logger, err := logging.New(logging.Options{
		Level:  cfg.Logging.Level,
		Format: cfg.Logging.Format,
		Output: stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "logger init failed: %v\n", err)
		return 1
	}
	logger = logger.With("component", "engine", "server_id", cfg.Server.ID)
	logger.Info("starting joy-connect-engine",
		"version", version.Version,
		"log_level", cfg.Logging.Level,
		"log_format", cfg.Logging.Format,
		"data_dir", cfg.Storage.DataDir,
	)

	cpDB, audStore, azStore, idg, err := openControlStores(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() { _ = cpDB.Close() }()
	defer func() { _ = audStore.Close() }()
	roles, err := azStore.ListRoles(opts.ctx)
	if err != nil {
		fmt.Fprintf(stderr, "load roles: %v\n", err)
		return 1
	}
	eval, err := authz.NewEvaluator(roles, authz.PolicyConfig{
		SeparatePHIDuty:     cfg.Security.SeparatePHIDuty,
		RequireAccessReason: cfg.Security.RequireAccessReason,
		FourEyes:            cfg.Security.FourEyes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "init authz evaluator: %v\n", err)
		return 1
	}

	secStore, err := secrets.NewStore(cpDB, ring, opts.clock, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init secrets store: %v\n", err)
		return 1
	}

	var ldapProv auth.LDAPProvider
	if cfg.Auth.LDAP.Enabled {
		bindPass, rErr := secStore.Resolve(opts.ctx, string(cfg.Auth.LDAP.BindPasswordRef))
		if rErr != nil {
			fmt.Fprintf(stderr, "resolve LDAP bind password: %v\n", rErr)
			return 1
		}
		lp, lErr := auth.NewLDAPAuthenticator(cfg.Auth.LDAP, string(bindPass))
		if lErr != nil {
			fmt.Fprintf(stderr, "init LDAP authenticator: %v\n", lErr)
			return 1
		}
		ldapProv = lp
	}

	authSvc, err := auth.NewService(auth.Options{
		DB:             cpDB,
		Authz:          azStore,
		KeyRing:        ring,
		Audit:          audStore,
		Config:         cfg.Auth,
		RateLimit:      cfg.API.RateLimit,
		LDAP:           ldapProv,
		Clock:          opts.clock,
		IDGen:          idg,
		Argon2Override: opts.argon2Override,
	})
	if err != nil {
		fmt.Fprintf(stderr, "init auth service: %v\n", err)
		return 1
	}

	var oidcProv auth.OIDCProvider
	if cfg.Auth.OIDC.Enabled {
		oidcSec, rErr := secStore.Resolve(opts.ctx, string(cfg.Auth.OIDC.ClientSecretRef))
		if rErr != nil {
			fmt.Fprintf(stderr, "resolve OIDC client secret: %v\n", rErr)
			return 1
		}
		redirectURL := strings.TrimSpace(cfg.Auth.OIDC.RedirectURL)
		if redirectURL == "" {
			redirectURL = fmt.Sprintf("https://%s/api/v1/auth/oidc/callback", cfg.Server.HTTP.Listen)
		}
		op, oErr := auth.NewOIDCAuthenticator(opts.ctx, cfg.Auth.OIDC, redirectURL, string(oidcSec), nil)
		if oErr != nil {
			fmt.Fprintf(stderr, "init OIDC authenticator: %v\n", oErr)
			return 1
		}
		oidcProv = op
	}

	approvals, err := ops.NewApprovalStore(cpDB, opts.clock, idg, audStore)
	if err != nil {
		fmt.Fprintf(stderr, "init approvals store: %v\n", err)
		return 1
	}
	alerts, err := ops.NewAlertStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init alerts store: %v\n", err)
		return 1
	}
	logger.Info("control plane initialized",
		"db_backend", cpDB.Dialect(),
		"roles", len(roles),
		"ldap_enabled", cfg.Auth.LDAP.Enabled,
		"oidc_enabled", cfg.Auth.OIDC.Enabled,
	)

	handler, cleanupRuntime, err := buildServeHTTPHandler(cfg, opts, stderr, cpDB, audStore, azStore, eval, secStore, authSvc, ring, oidcProv, approvals, alerts, idg, logger)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer cleanupRuntime()

	srv, err := api.NewServer(cfg.Server.HTTP, handler)
	if err != nil {
		fmt.Fprintf(stderr, "init http server: %v\n", err)
		return 1
	}

	sigCtx, stopSig := signal.NotifyContext(opts.ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	notifyReloadSignals(sigCtx, func() {
		if rErr := srv.ReloadTLS(); rErr != nil {
			logger.Error("tls reload failed", "err", rErr)
		} else {
			logger.Info("tls certificate reloaded")
		}
	})

	fmt.Fprintf(stdout, "joy-connect-engine listening on %s\n", cfg.Server.HTTP.Listen)
	logger.Info("engine http server listening", "listen", cfg.Server.HTTP.Listen, "tls", srv.UseTLS())
	if opts.listener != nil {
		err = srv.Serve(sigCtx, opts.listener)
	} else {
		err = srv.ListenAndServe(sigCtx)
	}
	if err != nil {
		logger.Error("engine http server exited with error", "err", err)
		fmt.Fprintf(stderr, "server error: %v\n", err)
		return 1
	}
	logger.Info("joy-connect-engine stopped")
	return 0
}

func buildServeHTTPHandler(
	cfg *config.EngineConfig,
	opts runOptions,
	stderr io.Writer,
	cpDB *sqlite.Store,
	audStore *audit.Store,
	azStore *authz.Store,
	eval *authz.Evaluator,
	secStore *secrets.Store,
	authSvc *auth.Service,
	ring *secrets.KeyRing,
	oidcProv auth.OIDCProvider,
	approvals *ops.ApprovalStore,
	alerts *ops.AlertStore,
	idg *ids.Generator,
	logger *slog.Logger,
) (http.Handler, func(), error) {
	cleanup := func() {}
	flowStore, err := flows.NewStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		return nil, cleanup, fmt.Errorf("init flow store: %w", err)
	}
	idem, err := api.NewIdempotencyStore(cpDB, opts.clock, 24*time.Hour)
	if err != nil {
		return nil, cleanup, fmt.Errorf("init idempotency store: %w", err)
	}
	mreg, err := metrics.NewRegistry()
	if err != nil {
		return nil, cleanup, fmt.Errorf("init metrics registry: %w", err)
	}
	otelProv, err := telemetry.NewProvider(telemetry.ProviderOptions{
		Config:         cfg.Telemetry.OTel,
		ServiceVersion: version.Version,
		InstanceID:     cfg.Server.ID,
		Metrics:        mreg,
		Clock:          opts.clock,
		Logger:         logger,
	})
	if err != nil {
		return nil, cleanup, fmt.Errorf("init opentelemetry provider: %w", err)
	}
	sseHub := api.NewSSEHub(cfg.API.SSE, eval, opts.clock, 15*time.Second)
	sseHub.SetLogger(logger)
	sseHub.SetValidator(func(sessionHash, tokenID, principalID string) bool {
		if principalID == "" {
			return false
		}
		vCtx, vCancel := context.WithTimeout(opts.ctx, 2*time.Second)
		defer vCancel()
		nowNs := opts.clock.Now().UnixNano()
		var status string
		if err := cpDB.Reader().QueryRowContext(vCtx, `SELECT status FROM users WHERE id = ?`, principalID).Scan(&status); err != nil || status != "active" {
			return false
		}
		if sessionHash != "" {
			var expNs int64
			if err := cpDB.Reader().QueryRowContext(vCtx, `SELECT expires_at_ns FROM sessions WHERE token_hash = ? AND user_id = ?`, sessionHash, principalID).Scan(&expNs); err != nil || expNs <= nowNs {
				return false
			}
		}
		if tokenID != "" {
			var revNs, expNs int64
			if err := cpDB.Reader().QueryRowContext(vCtx, `SELECT revoked_at_ns, expires_at_ns FROM api_tokens WHERE id = ? AND user_id = ?`, tokenID, principalID).Scan(&revNs, &expNs); err != nil || revNs != 0 || (expNs > 0 && expNs <= nowNs) {
				return false
			}
		}
		return true
	})

	bgCtx, bgCancel := context.WithCancel(opts.ctx)
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				pCtx, pCancel := context.WithTimeout(bgCtx, 10*time.Second)
				_, _ = idem.PruneExpired(pCtx)
				pCancel()
			}
		}
	}()
	if cfg.Audit.Anchor.Daily {
		go func() {
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-bgCtx.Done():
					return
				case <-ticker.C:
					aCtx, aCancel := context.WithTimeout(bgCtx, 10*time.Second)
					if _, aErr := audStore.AnchorDailyHead(aCtx); aErr != nil {
						logger.Error("daily audit anchor failed", "err", aErr)
					}
					aCancel()
				}
			}
		}()
	}

	var clusterCoord *cluster.Coordinator
	var stopClusterHB, stopClusterBridge func()
	if cfg.Cluster.Enabled {
		var cErr error
		clusterCoord, cErr = cluster.New(cluster.Options{
			Store:              cpDB,
			NodeID:             cfg.Server.ID,
			AdvertiseURL:       cfg.Cluster.AdvertiseURL,
			Version:            version.Version,
			LeaseTTL:           cfg.Cluster.LeaseTTL.Std(),
			HeartbeatInterval:  cfg.Cluster.HeartbeatInterval.Std(),
			StaleNodeThreshold: cfg.Cluster.NodeTTL.Std(),
			PollInterval:       cfg.Cluster.EventPollInterval.Std(),
			Clock:              opts.clock,
			Logger:             logger,
		})
		if cErr != nil {
			bgCancel()
			sseHub.Close()
			return nil, cleanup, fmt.Errorf("init cluster coordinator: %w", cErr)
		}
		stopClusterHB = clusterCoord.StartHeartbeat(opts.ctx, nil)
		sseHub.SetClusterPublisherWithMeta(func(ev api.SSEEvent, payloadJSON string) {
			if ev.OwnerPrincipalID != "" {
				return
			}
			var tagsJSON string
			if len(ev.FlowTags) > 0 {
				if tb, mErr := json.Marshal(ev.FlowTags); mErr == nil {
					tagsJSON = string(tb)
				}
			}
			go func() {
				pubCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = clusterCoord.PublishEventWithMeta(pubCtx, cluster.ClusterEvent{
					Topic:        ev.Topic,
					EventType:    ev.EventType,
					FlowID:       ev.FlowID,
					PayloadJSON:  payloadJSON,
					RequiredPerm: string(ev.RequiredPerm),
					ResourceKind: string(ev.ResourceKind),
					FlowTagsJSON: tagsJSON,
					FlowGroup:    ev.FlowGroup,
				})
			}()
		})
		stopClusterBridge = clusterCoord.StartEventBridge(opts.ctx, func(ev cluster.ClusterEvent) {
			if ev.OwnerPrincipalID != "" {
				return
			}
			if ev.Topic == "roles" && ev.EventType == "roles.reloaded" {
				rCtx, rCancel := context.WithTimeout(context.Background(), 5*time.Second)
				if roles, lErr := azStore.ListRoles(rCtx); lErr == nil {
					eval.SetCustomRoles(roles)
				}
				rCancel()
			}
			var data any
			if err := json.Unmarshal([]byte(ev.PayloadJSON), &data); err != nil {
				data = ev.PayloadJSON
			}
			var tags []string
			if ev.FlowTagsJSON != "" {
				_ = json.Unmarshal([]byte(ev.FlowTagsJSON), &tags)
			}
			reqPerm := authz.Perm(ev.RequiredPerm)
			if reqPerm == "" {
				reqPerm = authz.PermFlowRead
			}
			resKind := authz.ResourceKind(ev.ResourceKind)
			if resKind == "" {
				resKind = authz.ResourceFlow
			}
			sseHub.PublishLocal(api.SSEEvent{
				Topic:        ev.Topic,
				EventType:    ev.EventType,
				FlowID:       ev.FlowID,
				FlowTags:     tags,
				FlowGroup:    ev.FlowGroup,
				RequiredPerm: reqPerm,
				ResourceKind: resKind,
				Data:         data,
			})
		})
	}
	stopCluster := func() {
		bgCancel()
		if stopClusterBridge != nil {
			stopClusterBridge()
		}
		if stopClusterHB != nil {
			stopClusterHB()
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = otelProv.Shutdown(shutCtx)
		shutCancel()
	}

	if bootTok, created, err := authSvc.EnsureBootstrapToken(opts.ctx); err != nil {
		stopCluster()
		sseHub.Close()
		return nil, cleanup, fmt.Errorf("bootstrap check failed: %w", err)
	} else if created {
		fmt.Fprintf(stderr, "WARNING: no administrator exists yet; one-time bootstrap setup token (valid 15m): bootstrap_token=%s\n", bootTok)
	}

	liveStore, err := livestore.New(cpDB, opts.clock, idg)
	if err != nil {
		stopCluster()
		sseHub.Close()
		return nil, cleanup, fmt.Errorf("init live store: %w", err)
	}
	liveStore.SetEncryption(ring, ring != nil)
	vfsReg := vfs.NewRegistry(func(ctx context.Context, ref string) (string, error) {
		b, rErr := secStore.Resolve(ctx, ref)
		if rErr != nil {
			return "", rErr
		}
		return string(b), nil
	})
	dataDir := resolvedDataDir(cfg)
	vfsReg.SetPolicy(vfs.Policy{
		AllowedLocalRoots:      cfg.Security.AllowedLocalVFSRoots,
		DeniedLocalPaths:       deniedLocalVFSPaths(cfg, dataDir),
		EnforceLocalRoots:      true,
		TOFUStateDir:           filepath.Join(dataDir, "sftp-tofu"),
		AllowArbitraryKrb5Conf: false,
	})
	blStore, err := blob.NewStore(blob.StoreOptions{
		RootDir:        dataDir,
		DB:             cpDB,
		Ring:           ring,
		EncryptContent: ring != nil,
		HMACAddressing: ring != nil && cfg.Storage.BlobHMACAddressing,
		Clock:          opts.clock,
		IDs:            idg,
	})
	if err != nil {
		stopCluster()
		sseHub.Close()
		return nil, cleanup, fmt.Errorf("init blob store: %w", err)
	}
	connStore, err := connections.NewStore(cpDB, opts.clock, idg)
	if err != nil {
		stopCluster()
		sseHub.Close()
		return nil, cleanup, fmt.Errorf("init connections store: %w", err)
	}
	libStore, err := library.NewStore(library.StoreOptions{DB: cpDB, Clock: opts.clock, IDs: idg})
	if err != nil {
		stopCluster()
		sseHub.Close()
		return nil, cleanup, fmt.Errorf("init library store: %w", err)
	}
	secResolve := func(ctx context.Context, name string) (string, error) {
		b, rErr := secStore.Resolve(ctx, name)
		if rErr != nil {
			return "", rErr
		}
		return string(b), nil
	}
	lookups := script.NewLookupStore()
	engOpts := engine.Options{
		Flows:             flowStore,
		Live:              liveStore,
		DB:                cpDB,
		Cluster:           clusterCoord,
		VFS:               vfsReg,
		Lookups:           lookups,
		Blobs:             blStore,
		Connections:       connStore,
		Libraries:         libStore,
		SecretResolver:    secResolve,
		Clock:             opts.clock,
		AllowGlobalMap:    cfg.Engine.AllowGlobalMap,
		ScriptSandbox:     cfg.Engine.ScriptSandbox,
		MaxScriptMemoryMB: cfg.Engine.MaxScriptMemoryMB,
		Registry:          mreg,
		Telemetry:         otelProv,
		Logger:            logger,
		SSEPublish: func(event string, payload any) {
			topic := "runtime"
			reqPerm := authz.PermFlowRead
			resKind := authz.ResourceFlow
			switch event {
			case "flow.status":
				topic = "flow.status"
			case "message.processed":
				topic = "messages"
				reqPerm = authz.PermMessageReadMeta
				resKind = authz.ResourceMessage
			}
			var flowID string
			switch v := payload.(type) {
			case engine.FlowRuntimeStatus:
				flowID = v.FlowID
			case *engine.FlowRuntimeStatus:
				if v != nil {
					flowID = v.FlowID
				}
			case engine.MessageProcessedEvent:
				flowID = v.FlowID
			case *engine.MessageProcessedEvent:
				if v != nil {
					flowID = v.FlowID
				}
			case map[string]any:
				if s, ok := v["flow_id"].(string); ok {
					flowID = s
				}
			}
			sseHub.Publish(api.SSEEvent{
				Topic:        topic,
				EventType:    event,
				FlowID:       flowID,
				RequiredPerm: reqPerm,
				ResourceKind: resKind,
				Data:         payload,
			})
		},
	}
	engOpts.Script = engine.NewScriptEngine(engOpts)
	mgr, err := engine.NewManager(engOpts)
	if err != nil {
		stopCluster()
		sseHub.Close()
		return nil, cleanup, fmt.Errorf("init flow engine: %w", err)
	}
	cleanup = func() {
		logger.Info("shutting down engine runtime")
		_ = mgr.Shutdown(context.Background())
		stopCluster()
		sseHub.Close()
	}

	cat, err := msglog.NewCatalog(cpDB, opts.clock, filepath.Join(dataDir, "parquet"))
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("init msglog catalog: %w", err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(cpDB, cat, codec, opts.clock, idg)
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("init msglog flusher: %w", err)
	}
	compactor, err := msglog.NewCompactor(cat, codec, codec, opts.clock, idg)
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("init msglog compactor: %w", err)
	}
	compactor.SetBlobStore(blStore)
	if removedTmp := msglog.CleanupTempFiles(cat.DataDir()); removedTmp > 0 {
		logger.Info("removed orphaned parquet temp files on startup", "count", removedTmp)
	}
	searcher, err := search.NewSearcher(cpDB, cat, codec, ring)
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("init msglog searcher: %w", err)
	}
	mgr.SetArchiveLoader(searcher)

	// Background Parquet flusher & compactor loop (msglog.md §4).
	flushEvery := cfg.Storage.MessageLog.FlushInterval.Std()
	if flushEvery <= 0 {
		flushEvery = 10 * time.Second
	} else if flushEvery < time.Second {
		flushEvery = time.Second
	}
	errHold := cfg.Storage.ErrorHold.Std()
	compactionEnabled := cfg.Storage.MessageLog.Compaction.Enabled
	compactTargetBytes := int64(cfg.Storage.MessageLog.Compaction.TargetBytes)
	if compactTargetBytes <= 0 {
		compactTargetBytes = 64 << 20
	}
	go runBackgroundMsglogLoop(bgCtx, cpDB, flowStore, cat, flusher, compactor, cfg.Server.ID, flushEvery, errHold, compactionEnabled, compactTargetBytes, ring, logger)

	reg := api.NewRegistry()
	readyFn := func(ctx context.Context) error { return cpDB.Reader().PingContext(ctx) }
	routeSteps := []struct {
		name string
		fn   func() error
	}{
		{"system", func() error {
			return api.RegisterSystemRoutes(reg, api.SystemRouteDeps{
				ReadyCheck: readyFn, Metrics: mreg,
				OpenAPIInfo: api.OpenAPIInfo{Title: "Joy Connect Engine API", Version: version.Version},
			})
		}},
		{"auth", func() error {
			return api.RegisterAuthRoutes(reg, api.AuthRouteDeps{
				Auth: authSvc, Authz: eval, AuthzStore: azStore, Audit: audStore, SSE: sseHub, Clock: opts.clock,
				TrustedProxies: cfg.Server.HTTP.TrustedProxies, TrustedBFFCerts: cfg.Server.HTTP.TrustedBFFCerts,
				OIDC: oidcProv, OIDCConfig: cfg.Auth.OIDC, KeyRing: ring, Approvals: approvals,
			})
		}},
		{"flow", func() error {
			return api.RegisterFlowRoutes(reg, api.FlowRouteDeps{
				Store: flowStore, Authz: eval, IsDeployed: mgr.IsDeployed, SSE: sseHub, MaxBodySize: int64(cfg.API.MaxBody),
			})
		}},
		{"audit", func() error {
			return api.RegisterAuditAndSystemInfoRoutes(reg, api.AuditRouteDeps{
				Audit: audStore, Cluster: clusterCoord, DBBackend: cpDB.Dialect(), ReadyCheck: readyFn, ServerID: cfg.Server.ID,
				TrustedProxies: cfg.Server.HTTP.TrustedProxies,
			})
		}},
		{"runtime", func() error {
			return api.RegisterRuntimeRoutes(reg, api.RuntimeRouteDeps{
				Flows: flowStore, Live: liveStore, Searcher: searcher, Engine: mgr, Authz: eval, Audit: audStore, SSE: sseHub, MaxBodySize: int64(cfg.API.MaxBody),
				TrustedProxies: cfg.Server.HTTP.TrustedProxies,
			})
		}},
		{"search/ops", func() error {
			return api.RegisterSearchOpsRoutes(reg, api.SearchOpsRouteDeps{
				Flows: flowStore, Catalog: cat, Flusher: flusher, Compactor: compactor, Reader: codec, Searcher: searcher,
				Secrets: secStore, KeyRing: ring, Approvals: approvals, Alerts: alerts,
				Authz: eval, Audit: audStore, SSE: sseHub, MaxBodySize: int64(cfg.API.MaxBody), ServerID: cfg.Server.ID,
				TrustedProxies: cfg.Server.HTTP.TrustedProxies,
			})
		}},
		{"platform", func() error {
			return api.RegisterPlatformRoutes(reg, api.PlatformRouteDeps{
				Blobs: blStore, Connections: connStore, Libraries: libStore,
				Authz: eval, Audit: audStore, MaxBodySize: int64(cfg.API.MaxBody),
				TrustedProxies: cfg.Server.HTTP.TrustedProxies,
			})
		}},
		{"gui", func() error {
			return api.RegisterGUIRoutes(reg, api.GUIRouteDeps{
				DB: cpDB, Flows: flowStore, Live: liveStore, Authz: eval, Audit: audStore,
				Clock: opts.clock, IDGen: idg, Logger: logger, SSE: sseHub, MaxBodySize: int64(cfg.API.MaxBody),
			})
		}},
	}
	for _, st := range routeSteps {
		if err := st.fn(); err != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("register %s routes: %w", st.name, err)
		}
	}
	logger.Info("api routes registered", "groups", len(routeSteps))

	handler, err := api.BuildHandler(reg, api.Dependencies{
		Auth: authSvc, Authz: eval, Audit: audStore, Approvals: approvals, Idempotency: idem, Logger: logger, Metrics: mreg, Telemetry: otelProv,
		Clock: opts.clock, IDGen: idg, APIConfig: cfg.API, AllowedOrigins: cfg.API.CORS.AllowedOrigins,
		TrustedProxies: cfg.Server.HTTP.TrustedProxies, TrustedBFFCerts: cfg.Server.HTTP.TrustedBFFCerts, Version: version.Version,
	})
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("build http handler: %w", err)
	}
	restoreRep, restoreErr := mgr.RestoreDeployedFlows(opts.ctx)
	if restoreErr != nil {
		logger.Error("restore deployed flows failed", "err", restoreErr)
	} else {
		for fid, msg := range restoreRep.Errors {
			logger.Error("restore deployed flow failed", "flow_id", fid, "err", msg)
		}
		if len(restoreRep.Restored) > 0 || len(restoreRep.Errors) > 0 {
			logger.Info("restored deployed flows on startup",
				"restored", len(restoreRep.Restored),
				"started", len(restoreRep.Started),
				"errors", len(restoreRep.Errors),
			)
		}
	}
	return handler, cleanup, nil
}

func runBackgroundMsglogLoop(
	ctx context.Context,
	cpDB *sqlite.Store,
	flowStore *flows.Store,
	cat *msglog.Catalog,
	flusher *msglog.Flusher,
	compactor *msglog.Compactor,
	serverID string,
	flushEvery time.Duration,
	errorHold time.Duration,
	compactionEnabled bool,
	compactTargetBytes int64,
	ring *secrets.KeyRing,
	logger *slog.Logger,
) {
	const (
		flushBatchSize    = 5000
		flushMinMessages  = 1000
		flushMaxAge       = 2 * time.Minute
		maxBatchesPerFlow = 4
		compactMinFiles   = 6
		compactInterval   = 1 * time.Minute
	)
	var lastCompact time.Time

	runPass := func() {
		passCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		allFlows, err := flowStore.List(passCtx, flows.ListFilter{}, authz.AllFlowsScope())
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("background parquet flush failed to list flows", "err", err)
			}
			return
		}
		doCompact := compactionEnabled && time.Since(lastCompact) >= compactInterval
		if doCompact {
			lastCompact = time.Now()
		}
		var flushedAny, compactedAny bool
		for _, fl := range allFlows {
			if passCtx.Err() != nil {
				return
			}
			opts := msglog.FlushOptionsFromFlow(fl, serverID, errorHold, ring, flushBatchSize)
			opts.MinMessages = flushMinMessages
			opts.MaxAge = flushMaxAge
			totalMsgs := 0
			totalRows := 0
			lastFile := ""
			for batch := 0; batch < maxBatchesPerFlow; batch++ {
				if passCtx.Err() != nil {
					return
				}
				res, fErr := flusher.FlushFlow(passCtx, fl.ID, opts)
				if fErr != nil {
					if ctx.Err() == nil {
						logger.Warn("background parquet flush failed", "flow_id", fl.ID, "err", fErr)
					}
					break
				}
				totalMsgs += res.MessagesFlushed
				totalRows += res.RowsWritten
				if res.File != nil {
					lastFile = res.File.Path
				}
				if res.MessagesFlushed < flushBatchSize {
					break
				}
			}
			if totalMsgs > 0 {
				flushedAny = true
				logger.Info("flushed messages to parquet",
					"flow_id", fl.ID,
					"messages", totalMsgs,
					"rows", totalRows,
					"file", lastFile,
				)
			}
			if doCompact && compactor != nil {
				cres, cErr := compactor.CompactFlow(passCtx, fl.ID, msglog.CompactOptions{
					TargetBytes:     compactTargetBytes,
					Tiered:          true,
					MinTierFiles:    compactMinFiles,
					EncryptContent:  opts.EncryptContent,
					EncryptMetadata: opts.EncryptMetadata,
					KeyRing:         ring,
					TrigramStages:   opts.TrigramStages,
				})
				if cErr != nil {
					if ctx.Err() == nil {
						logger.Warn("background parquet compaction failed", "flow_id", fl.ID, "err", cErr)
					}
				} else if cres.CompactedFiles > 0 {
					compactedAny = true
					logger.Info("compacted parquet files",
						"flow_id", fl.ID,
						"compacted_files", cres.CompactedFiles,
						"output_files", cres.OutputFiles,
						"rows_kept", cres.RowsKept,
						"rows_purged", cres.RowsPurged,
					)
				}
			}
		}
		if doCompact {
			if pruned, pErr := cat.PruneObsoleteFiles(passCtx, 10*time.Minute); pErr != nil {
				if ctx.Err() == nil {
					logger.Warn("background obsolete parquet catalog prune failed", "err", pErr)
				}
			} else if pruned > 0 {
				logger.Info("pruned obsolete parquet catalog rows", "count", pruned)
			}
		}
		if (flushedAny || compactedAny || doCompact) && cpDB != nil {
			if rErr := cpDB.ReclaimSpace(passCtx, 1000); rErr != nil && ctx.Err() == nil {
				logger.Warn("background sqlite space reclamation failed", "err", rErr)
			}
		}
	}

	// Drain any existing live backlog promptly after startup, then follow flush_interval.
	startupTimer := time.NewTimer(2 * time.Second)
	defer startupTimer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-startupTimer.C:
		runPass()
	}

	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runPass()
		}
	}
}

func runMigrate(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	asJSON := fs.Bool("json", false, "output migration result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}

	cpDB, err := openControlPlane(opts.ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "migrate control-plane failed: %v\n", err)
		return 1
	}
	var cpVer int64
	_ = cpDB.Reader().QueryRowContext(opts.ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied = 1`).Scan(&cpVer)
	_ = cpDB.Close()

	audStore, err := openAuditStore(opts.ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "migrate audit db failed: %v\n", err)
		return 1
	}
	_ = audStore.Close()

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"control_plane_version": cpVer,
			"audit_migrated":        true,
		})
		return 0
	}
	fmt.Fprintf(stdout, "migrations applied: control_plane_version=%d audit_db=ok\n", cpVer)
	return 0
}

func runUser(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: joy-connect-engine user <create|list|reset|unlock|revoke-all> [flags]")
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "create":
		return runUserCreate(rest, stdout, stderr, opts)
	case "list":
		return runUserList(rest, stdout, stderr, opts)
	case "reset":
		return runUserReset(rest, stdout, stderr, opts)
	case "unlock":
		return runUserUnlock(rest, stdout, stderr, opts)
	case "revoke-all":
		return runUserRevokeAll(rest, stdout, stderr, opts)
	default:
		fmt.Fprintf(stderr, "unknown user subcommand %q\n", sub)
		return 2
	}
}

func openControlStores(cfg *config.EngineConfig, opts runOptions) (*sqlite.Store, *audit.Store, *authz.Store, *ids.Generator, error) {
	cpDB, err := openControlPlane(opts.ctx, cfg, opts)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("open control-plane db: %w", err)
	}
	audStore, err := openAuditStore(opts.ctx, cfg, opts)
	if err != nil {
		_ = cpDB.Close()
		return nil, nil, nil, nil, fmt.Errorf("open audit db: %w", err)
	}
	idg := ids.NewGenerator(opts.clock, nil)
	azStore, err := authz.NewStore(cpDB, opts.clock, idg)
	if err != nil {
		_ = audStore.Close()
		_ = cpDB.Close()
		return nil, nil, nil, nil, fmt.Errorf("init authz store: %w", err)
	}
	if err := azStore.SeedBuiltInRoles(opts.ctx); err != nil {
		_ = audStore.Close()
		_ = cpDB.Close()
		return nil, nil, nil, nil, fmt.Errorf("seed built-in roles: %w", err)
	}
	return cpDB, audStore, azStore, idg, nil
}

func openUserTooling(cfg *config.EngineConfig, opts runOptions) (*sqlite.Store, *audit.Store, *authz.Store, *auth.Service, error) {
	cpDB, audStore, azStore, idg, err := openControlStores(cfg, opts)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	svc, err := auth.NewService(auth.Options{
		DB:             cpDB,
		Authz:          azStore,
		Audit:          audStore,
		Config:         cfg.Auth,
		Clock:          opts.clock,
		IDGen:          idg,
		Argon2Override: opts.argon2Override,
	})
	if err != nil {
		_ = audStore.Close()
		_ = cpDB.Close()
		return nil, nil, nil, nil, err
	}
	return cpDB, audStore, azStore, svc, nil
}

func runUserCreate(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("user create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	username := fs.String("username", "", "username")
	password := fs.String("password", "", "initial password (deprecated: leaks via argv; prefer --password-stdin)")
	passwordStdin := fs.Bool("password-stdin", false, "read initial password from stdin")
	rolesCSV := fs.String("role", "", "comma-separated global RBAC role names")
	ptype := fs.String("type", auth.PrincipalTypeUser, "principal type: user or service")
	mustChange := fs.Bool("must-change", false, "require password change at first login")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pw, err := resolveCLIPassword(*password, *passwordStdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "password input error: %v\n", err)
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, azStore, svc, err := openUserTooling(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	u, err := svc.CreateUser(opts.ctx, auth.CreateUserInput{
		Username:           *username,
		PrincipalType:      *ptype,
		Password:           pw,
		MustChangePassword: *mustChange,
		CreatedBy:          "cli",
	})
	if err != nil {
		fmt.Fprintf(stderr, "create user failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*rolesCSV) != "" {
		var bindings []authz.Binding
		for _, r := range strings.Split(*rolesCSV, ",") {
			name := strings.TrimSpace(r)
			if name == "" {
				continue
			}
			bindings = append(bindings, authz.Binding{RoleName: name, ScopeKind: authz.ScopeGlobal})
		}
		if len(bindings) > 0 {
			if err := azStore.PutBindings(opts.ctx, u.ID, bindings, "cli"); err != nil {
				fmt.Fprintf(stderr, "assign roles failed: %v\n", err)
				return 1
			}
		}
	}
	fmt.Fprintf(stdout, "created user id=%s username=%s type=%s\n", u.ID, u.Username, u.PrincipalType)
	return 0
}

func runUserList(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("user list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, svc, err := openUserTooling(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	users, err := svc.ListUsers(opts.ctx)
	if err != nil {
		fmt.Fprintf(stderr, "list users failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(users)
		return 0
	}
	for _, u := range users {
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", u.ID, u.Username, u.PrincipalType, u.Status)
	}
	return 0
}

func runUserReset(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("user reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	username := fs.String("username", "", "username")
	password := fs.String("password", "", "new password (deprecated: leaks via argv; prefer --password-stdin)")
	passwordStdin := fs.Bool("password-stdin", false, "read new password from stdin")
	mustChange := fs.Bool("must-change", true, "require password change at next login")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pw, err := resolveCLIPassword(*password, *passwordStdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "password input error: %v\n", err)
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, svc, err := openUserTooling(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	u, err := svc.GetUserByUsername(opts.ctx, *username)
	if err != nil {
		fmt.Fprintf(stderr, "lookup user failed: %v\n", err)
		return 1
	}
	if err := svc.ResetPassword(opts.ctx, u.ID, pw, *mustChange, "cli"); err != nil {
		fmt.Fprintf(stderr, "reset password failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "reset password for %s (%s)\n", u.Username, u.ID)
	return 0
}

func runUserUnlock(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("user unlock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	username := fs.String("username", "", "username")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, svc, err := openUserTooling(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	u, err := svc.GetUserByUsername(opts.ctx, *username)
	if err != nil {
		fmt.Fprintf(stderr, "lookup user failed: %v\n", err)
		return 1
	}
	if err := svc.UnlockUser(opts.ctx, u.ID); err != nil {
		fmt.Fprintf(stderr, "unlock user failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "unlocked user %s (%s)\n", u.Username, u.ID)
	return 0
}

func runUserRevokeAll(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("user revoke-all", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	username := fs.String("username", "", "username")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, svc, err := openUserTooling(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	u, err := svc.GetUserByUsername(opts.ctx, *username)
	if err != nil {
		fmt.Fprintf(stderr, "lookup user failed: %v\n", err)
		return 1
	}
	if err := svc.RevokeAllSessions(opts.ctx, u.ID, "cli"); err != nil {
		fmt.Fprintf(stderr, "revoke-all failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "revoked all sessions and API tokens for %s (%s)\n", u.Username, u.ID)
	return 0
}

func runSecrets(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) == 0 || args[0] != "rekey" {
		fmt.Fprintln(stderr, "usage: joy-connect-engine secrets rekey [flags]")
		return 2
	}
	fs := flag.NewFlagSet("secrets rekey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	newKeyFile := fs.String("new-key-file", "", "path to new master key file")
	newKeyEnv := fs.String("new-key-env", "", "env var containing new master key")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*newKeyFile) == "" && strings.TrimSpace(*newKeyEnv) == "" {
		fmt.Fprintln(stderr, "must specify --new-key-file or --new-key-env")
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	curRing, err := loadMasterKeyRing(opts.ctx, cfg, opts.lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "load current master key: %v\n", err)
		return 1
	}
	var newRing *secrets.KeyRing
	if strings.TrimSpace(*newKeyFile) != "" {
		if err := checkFilePermissions(*newKeyFile, false); err != nil {
			fmt.Fprintf(stderr, "new key file check failed: %v\n", err)
			return 1
		}
		newRing, err = secrets.FileProvider{Path: *newKeyFile}.Load(opts.ctx)
	} else {
		newRing, err = secrets.EnvProvider{VarName: *newKeyEnv, Lookup: opts.lookupEnv}.Load(opts.ctx)
	}
	if err != nil {
		fmt.Fprintf(stderr, "load new master key: %v\n", err)
		return 1
	}

	cpDB, err := openControlPlane(opts.ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open control-plane db: %v\n", err)
		return 1
	}
	defer func() { _ = cpDB.Close() }()

	secStore, err := secrets.NewStore(cpDB, curRing, opts.clock, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init secrets store: %v\n", err)
		return 1
	}
	curActive := curRing.Active()
	defer curActive.Zero()
	newActive := newRing.Active()
	defer newActive.Zero()
	if curActive.ID == newActive.ID && !secrets.Equal(curActive.Key[:], newActive.Key[:]) {
		fmt.Fprintf(stderr, "rekey rejected: key id %d already exists with different key material; provide a keyring JSON with a new active key id (e.g. {\"active\": %d, \"keys\": {\"%d\": \"<old>\", \"%d\": \"<new>\"}}) so historical encrypted archives and blobs remain decryptable\n",
			newActive.ID, curActive.ID+1, curActive.ID, curActive.ID+1)
		return 1
	}

	n, err := secStore.Rekey(opts.ctx, newActive, "cli")
	if err != nil {
		fmt.Fprintf(stderr, "rekey failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "rekeyed %d secrets to key id=%d (replace configured master key before restart)\n", n, newRing.Active().ID)
	return 0
}

func runAudit(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(stderr, "usage: joy-connect-engine audit verify [flags]")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	asJSON := fs.Bool("json", false, "output verification report as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	audStore, err := openAuditStore(opts.ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open audit db: %v\n", err)
		return 1
	}
	defer func() { _ = audStore.Close() }()

	rep, err := audStore.Verify(opts.ctx, 1, nil)
	if err != nil {
		fmt.Fprintf(stderr, "audit verify error: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else {
		fmt.Fprintf(stdout, "audit verify: valid=%v verified=%d last_id=%d error=%s\n", rep.Valid, rep.VerifiedEvents, rep.LastID, rep.Error)
	}
	if !rep.Valid {
		return 1
	}
	return 0
}

type backupFileEntry struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	Encrypted bool   `json:"encrypted,omitempty"`
}

type backupManifest struct {
	CreatedAt         time.Time         `json:"created_at"`
	EngineVersion     string            `json:"engine_version"`
	Encrypted         bool              `json:"encrypted,omitempty"`
	MasterKeyExcluded bool              `json:"master_key_excluded"`
	Files             []backupFileEntry `json:"files"`
}

func runBackup(args []string, stdout, stderr io.Writer, opts runOptions) int {
	return runBackupComplete(args, stdout, stderr, opts)
}

func runCompletion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: joy-connect-engine completion <bash|zsh|powershell>")
		return 2
	}
	switch args[0] {
	case "bash":
		fmt.Fprint(stdout, bashCompletionScript)
	case "zsh":
		fmt.Fprint(stdout, zshCompletionScript)
	case "powershell":
		fmt.Fprint(stdout, powershellCompletionScript)
	default:
		fmt.Fprintf(stderr, "unsupported shell %q (expected bash, zsh, or powershell)\n", args[0])
		return 2
	}
	return 0
}

func loadMasterKeyRing(ctx context.Context, cfg *config.EngineConfig, lookup config.EnvLookup) (*secrets.KeyRing, error) {
	prov := strings.ToLower(strings.TrimSpace(cfg.Secrets.Provider))
	if prov == "" {
		prov = "file"
	}
	switch prov {
	case "file":
		path := strings.TrimSpace(cfg.Secrets.MasterKeyFile)
		if path == "" {
			path = filepath.Join(cfg.Storage.DataDir, "master.key")
		}
		if err := checkFilePermissions(path, false); err != nil {
			return nil, err
		}
		return secrets.FileProvider{Path: path}.Load(ctx)
	case "env":
		return secrets.EnvProvider{VarName: cfg.Secrets.MasterKeyEnv, Lookup: lookup}.Load(ctx)
	default:
		return nil, errs.New(errs.KindValidation, "unsupported_secrets_provider", fmt.Sprintf("unsupported secrets provider %q", cfg.Secrets.Provider))
	}
}

func resolvedDataDir(cfg *config.EngineConfig) string {
	if cfg.Cluster.Enabled && strings.TrimSpace(cfg.Cluster.SharedDataDir) != "" {
		return strings.TrimSpace(cfg.Cluster.SharedDataDir)
	}
	return cfg.Storage.DataDir
}

func resolvedControlPlanePath(cfg *config.EngineConfig) string {
	p := strings.TrimSpace(cfg.Storage.SQLite.Path)
	if p == "" {
		p = filepath.Join(cfg.Storage.DataDir, "control-plane.db")
	}
	return p
}

func resolveCLIPassword(flagVal string, fromStdin bool, stderr io.Writer) (string, error) {
	if fromStdin && flagVal != "" {
		return "", fmt.Errorf("cannot combine --password and --password-stdin")
	}
	if fromStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return "", fmt.Errorf("read password from stdin: %w", err)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		if pw == "" {
			return "", fmt.Errorf("password read from stdin is empty")
		}
		return pw, nil
	}
	if flagVal != "" {
		fmt.Fprintln(stderr, "warning: --password exposes credentials via process arguments; use --password-stdin instead")
	}
	return flagVal, nil
}

func resolvedAuditPath(cfg *config.EngineConfig) string {
	p := strings.TrimSpace(cfg.Audit.DB)
	if p == "" {
		return filepath.Join(cfg.Storage.DataDir, "audit.db")
	}
	if strings.Contains(p, "${data_dir}") {
		p = strings.ReplaceAll(p, "${data_dir}", cfg.Storage.DataDir)
	}
	return filepath.Clean(p)
}

func resolvedAuditPostgresDSN(cfg *config.EngineConfig) string {
	raw := strings.TrimSpace(cfg.Audit.DB)
	if strings.HasPrefix(raw, "postgres://") || strings.HasPrefix(raw, "postgresql://") || strings.Contains(raw, "host=") {
		return raw
	}
	return strings.TrimSpace(string(cfg.Storage.Postgres.DSN))
}

func deniedLocalVFSPaths(cfg *config.EngineConfig, dataDir string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			return
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	add(cfg.Storage.DataDir)
	add(dataDir)
	mk := strings.TrimSpace(cfg.Secrets.MasterKeyFile)
	if mk == "" && cfg.Storage.DataDir != "" {
		mk = filepath.Join(cfg.Storage.DataDir, "master.key")
	}
	if mk != "" {
		add(filepath.Dir(mk))
	}
	if cp := resolvedControlPlanePath(cfg); cp != "" {
		add(filepath.Dir(cp))
	}
	if ap := resolvedAuditPath(cfg); ap != "" && !strings.HasPrefix(ap, "postgres://") && !strings.HasPrefix(ap, "postgresql://") {
		add(filepath.Dir(ap))
	}
	return out
}

func resolvePostgresDSN(pg config.PostgresConfig, lookup config.EnvLookup) (string, error) {
	if fpath := strings.TrimSpace(pg.DSNFile); fpath != "" {
		if err := checkFilePermissions(fpath, false); err != nil {
			return "", fmt.Errorf("postgres dsn_file check failed: %w", err)
		}
		f, err := os.Open(fpath) // #nosec G304 -- operator-specified CLI backup/export path
		if err != nil {
			return "", fmt.Errorf("open postgres dsn_file: %w", err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 4096))
		if err != nil {
			return "", fmt.Errorf("read postgres dsn_file: %w", err)
		}
		dsn := strings.TrimSpace(string(raw))
		if dsn == "" {
			return "", fmt.Errorf("postgres dsn_file %q is empty", fpath)
		}
		return dsn, nil
	}
	if envName := strings.TrimSpace(pg.DSNEnv); envName != "" {
		if lookup == nil {
			lookup = os.LookupEnv
		}
		v, ok := lookup(envName)
		if !ok || strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("postgres dsn_env %q is not set", envName)
		}
		return strings.TrimSpace(v), nil
	}
	return strings.TrimSpace(string(pg.DSN)), nil
}

func openControlPlane(ctx context.Context, cfg *config.EngineConfig, opts runOptions) (*sqlite.Store, error) {
	if strings.EqualFold(strings.TrimSpace(cfg.Storage.Backend), sqlite.DialectPostgres) {
		dsn, err := resolvePostgresDSN(cfg.Storage.Postgres, opts.lookupEnv)
		if err != nil {
			return nil, err
		}
		sslMode := strings.TrimSpace(cfg.Storage.Postgres.SSLMode)
		if sslMode == "" {
			sslMode = "verify-full"
		}
		return sqlite.Open(ctx, sqlite.Options{
			Dialect:         sqlite.DialectPostgres,
			PostgresDSN:     dsn,
			SSLMode:         sslMode,
			Schema:          strings.TrimSpace(cfg.Storage.Postgres.Schema),
			MaxOpenConns:    cfg.Storage.Postgres.MaxOpenConns,
			MaxIdleConns:    cfg.Storage.Postgres.MaxIdleConns,
			ConnMaxLifetime: cfg.Storage.Postgres.ConnMaxLifetime.Std(),
			Clock:           opts.clock,
		})
	}
	p := resolvedControlPlanePath(cfg)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil { // #nosec G703 -- operator-configured database directory
		return nil, err
	}
	dur := sqlite.Durability(strings.TrimSpace(cfg.Storage.SQLite.Durability))
	if dur == "" {
		dur = sqlite.DurabilityFull
	}
	return sqlite.Open(ctx, sqlite.Options{
		Path:       p,
		Durability: dur,
		ReaderPool: cfg.Storage.SQLite.ReaderPool,
		Clock:      opts.clock,
	})
}

func openAuditStore(ctx context.Context, cfg *config.EngineConfig, opts runOptions) (*audit.Store, error) {
	if strings.EqualFold(strings.TrimSpace(cfg.Storage.Backend), sqlite.DialectPostgres) {
		return audit.Open(ctx, audit.Options{
			Dialect:         sqlite.DialectPostgres,
			PostgresDSN:     resolvedAuditPostgresDSN(cfg),
			MaxOpenConns:    cfg.Storage.Postgres.MaxOpenConns,
			MaxIdleConns:    cfg.Storage.Postgres.MaxIdleConns,
			ConnMaxLifetime: cfg.Storage.Postgres.ConnMaxLifetime.Std(),
			Clock:           opts.clock,
		})
	}
	p := resolvedAuditPath(cfg)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil { // #nosec G703 -- operator-configured database directory
		return nil, err
	}
	dur := sqlite.Durability(strings.TrimSpace(cfg.Storage.SQLite.Durability))
	if dur == "" {
		dur = sqlite.DurabilityFull
	}
	return audit.Open(ctx, audit.Options{
		DBPath:     p,
		Durability: dur,
		Clock:      opts.clock,
	})
}

func hashFileEntry(name, fullPath string) (backupFileEntry, error) {
	f, err := os.Open(fullPath) // #nosec G304 -- operator-specified CLI backup/export path
	if err != nil {
		return backupFileEntry{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return backupFileEntry{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return backupFileEntry{}, err
	}
	return backupFileEntry{
		Name:      name,
		SizeBytes: info.Size(),
		SHA256:    hex.EncodeToString(h.Sum(nil)),
	}, nil
}

const bashCompletionScript = `_joy_connect_engine_completions() {
  local cmds="serve migrate check user flow secrets storage audit backup healthcheck completion version help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "${COMP_WORDS[1]}") )
  fi
}
complete -F _joy_connect_engine_completions joy-connect-engine
`

const zshCompletionScript = `#compdef joy-connect-engine
local -a cmds
cmds=(serve migrate check user flow secrets storage audit backup healthcheck completion version help)
_describe 'command' cmds
`

const powershellCompletionScript = `Register-ArgumentCompleter -Native -CommandName joy-connect-engine -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  'serve','migrate','check','user','flow','secrets','storage','audit','backup','healthcheck','completion','version','help' |
    Where-Object { $_ -like "$wordToComplete*" } |
    ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }
}
`

func runStorage(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: joy-connect-engine storage <compact|purge|reindex|rescan|verify> [flags]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("storage "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	flowID := fs.String("flow", "", "flow ID (empty for all)")
	idsCSV := fs.String("ids", "", "comma-separated message IDs to tombstone and purge (for storage purge)")
	reason := fs.String("reason", "", "audit reason for erasure purge")
	trigramStages := fs.String("trigram-stages", "", "comma-separated trigram stages for storage reindex (e.g. raw)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	switch sub {
	case "compact", "purge", "reindex", "rescan", "verify":
	default:
		fmt.Fprintf(stderr, "unknown storage subcommand %q\n", sub)
		return 2
	}

	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	ring, err := loadMasterKeyRing(opts.ctx, cfg, opts.lookupEnv)
	if err != nil {
		fmt.Fprintf(stderr, "secrets key error: %v\n", err)
		return 1
	}
	cpDB, err := openControlPlane(opts.ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open control-plane db: %v\n", err)
		return 1
	}
	defer func() { _ = cpDB.Close() }()

	idg := ids.NewGenerator(opts.clock, nil)
	cat, err := msglog.NewCatalog(cpDB, opts.clock, filepath.Join(resolvedDataDir(cfg), "parquet"))
	if err != nil {
		fmt.Fprintf(stderr, "init catalog: %v\n", err)
		return 1
	}
	codec := msglog.NewParquetCodec()
	compactor, err := msglog.NewCompactor(cat, codec, codec, opts.clock, idg)
	if err != nil {
		fmt.Fprintf(stderr, "init compactor: %v\n", err)
		return 1
	}

	switch sub {
	case "compact":
		fids := []string{strings.TrimSpace(*flowID)}
		if fids[0] == "" {
			rows, qErr := cpDB.Reader().QueryContext(opts.ctx, `SELECT id FROM flows ORDER BY id ASC`)
			if qErr != nil {
				fmt.Fprintf(stderr, "list flows: %v\n", qErr)
				return 1
			}
			fids = nil
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err == nil {
					fids = append(fids, id)
				}
			}
			_ = rows.Close()
		}
		var compacted, kept, purged int
		for _, fid := range fids {
			if fid == "" {
				continue
			}
			res, cErr := compactor.CompactFlow(opts.ctx, fid, msglog.CompactOptions{KeyRing: ring})
			if cErr != nil {
				fmt.Fprintf(stderr, "compact %s failed: %v\n", fid, cErr)
				return 1
			}
			compacted += res.CompactedFiles
			kept += res.RowsKept
			purged += res.RowsPurged
		}
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"compacted_files": compacted, "rows_kept": kept, "rows_purged": purged})
		} else {
			fmt.Fprintf(stdout, "storage compact ok: compacted_files=%d rows_kept=%d rows_purged=%d\n", compacted, kept, purged)
		}
		return 0

	case "purge":
		return runStoragePurgeImpl(opts.ctx, cfg, opts, cat, compactor, ring, *flowID, *idsCSV, *reason, *asJSON, stdout, stderr)

	case "reindex":
		return runStorageReindexImpl(opts.ctx, compactor, *flowID, *trigramStages, *asJSON, stdout, stderr)

	case "rescan":
		n, rErr := cat.RescanFiles(opts.ctx, codec, strings.TrimSpace(*flowID), nil)
		if rErr != nil {
			fmt.Fprintf(stderr, "rescan failed: %v\n", rErr)
			return 1
		}
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"rescanned_files": n})
		} else {
			fmt.Fprintf(stdout, "storage rescan ok: rescanned_files=%d\n", n)
		}
		return 0

	case "verify":
		return runStorageVerifyImpl(cat, codec, strings.TrimSpace(*flowID), *asJSON, stdout, stderr, opts.ctx)
	}
	return 0
}

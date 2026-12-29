// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
	"github.com/pjlammertyn/joy-connect/internal/version"
)

type apiCtxKey int

const authContextKey apiCtxKey = 1

// AuthContext holds authenticated identity, method, and computed authorization filter on request context.
type AuthContext struct {
	Principal   authz.Principal
	Session     *auth.Session
	Token       *auth.APIToken
	AuthMethod  string // "session" | "token" | "public"
	Restricted  bool
	ScopeFilter authz.FlowScopeFilter
	stepUpFn    func(action string) error
}

// CheckStepUp enforces optional WebAuthn uv=required step-up for sessions and fails closed for API tokens (H-5).
func CheckStepUp(ctx context.Context, action string) error {
	ac, ok := AuthFromContext(ctx)
	if !ok || ac.stepUpFn == nil {
		return nil
	}
	return ac.stepUpFn(action)
}

// WithAuthContext returns a derived context carrying ac.
func WithAuthContext(ctx context.Context, ac AuthContext) context.Context {
	return context.WithValue(ctx, authContextKey, ac)
}

// AuthFromContext extracts AuthContext from ctx.
func AuthFromContext(ctx context.Context) (AuthContext, bool) {
	if ctx == nil {
		return AuthContext{}, false
	}
	ac, ok := ctx.Value(authContextKey).(AuthContext)
	return ac, ok
}

// Dependencies supplies shared security, storage, logging, and telemetry dependencies to the API middleware chain.
type Dependencies struct {
	Auth            *auth.Service
	Authz           *authz.Evaluator
	Audit           *audit.Store
	Approvals       *ops.ApprovalStore
	Idempotency     *IdempotencyStore
	Limiter         *auth.Limiter
	Logger          *slog.Logger
	Metrics         *metrics.Registry
	Telemetry       *telemetry.Provider
	Clock           clock.Clock
	IDGen           *ids.Generator
	APIConfig       config.APIConfig
	AllowedOrigins  []string
	TrustedProxies  []string
	TrustedBFFCerts []string
	ExpectedApp     string
	Version         string
}

// BuildHandler validates reg, wraps each route with the fixed middleware chain, and returns an HTTP router.
// Chain order (m0-g0.md WP0.10):
// recover -> request_id -> security_headers -> rate_limit -> authentication -> csrf -> authorization -> idempotency -> audit -> handler.
func BuildHandler(reg *Registry, deps Dependencies) (http.Handler, error) {
	if err := reg.Validate(); err != nil {
		return nil, err
	}
	clk := deps.Clock
	if clk == nil {
		clk = clock.Real()
	}
	if deps.IDGen == nil {
		deps.IDGen = ids.NewGenerator(clk, nil)
	}
	if deps.Version == "" {
		deps.Version = version.Version
	}
	if deps.APIConfig.MaxBody <= 0 {
		deps.APIConfig.MaxBody = config.ByteSize(DefaultMaxBodyBytes)
	}
	if deps.Limiter == nil && deps.Auth != nil {
		deps.Limiter = deps.Auth.Limiter()
	}
	trustedPrefixes := parseTrustedPrefixes(deps.TrustedProxies)

	mux := http.NewServeMux()
	for _, rt := range reg.Routes() {
		route := rt
		h := buildRouteChain(route, deps, trustedPrefixes)
		mux.Handle(route.Method+" "+route.Pattern, h)
	}

	// Intercept CORS preflight OPTIONS requests before ServeMux method matching returns 405.
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions && len(deps.AllowedOrigins) > 0 {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && isOriginAllowed(origin, deps.AllowedOrigins) {
				reqID := sanitizeRequestID(r.Header.Get("X-Request-Id"))
				if reqID == "" {
					if u, err := deps.IDGen.New(); err == nil {
						reqID = u.String()
					}
				}
				if reqID != "" {
					w.Header().Set("X-Request-Id", reqID)
				}
				if deps.Version != "" {
					w.Header().Set("X-JoyConnect-Version", deps.Version)
				}
				applySecurityHeaders(w.Header(), r, deps.AllowedOrigins)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	return root, nil
}

// SystemRouteDeps configures the built-in system routes registered by RegisterSystemRoutes.
type SystemRouteDeps struct {
	ReadyCheck  func(context.Context) error
	Metrics     *metrics.Registry
	OpenAPIInfo OpenAPIInfo
}

// RegisterSystemRoutes registers /livez, /readyz, /openapi.json, and /metrics (when Metrics != nil).
func RegisterSystemRoutes(reg *Registry, deps SystemRouteDeps) error {
	var routes []Route
	routes = append(routes,
		Route{
			Method:    http.MethodGet,
			Pattern:   "/livez",
			ID:        "systemLivez",
			Summary:   "Liveness probe",
			Tags:      []string{"system"},
			Public:    true,
			Audit:     AuditNone,
			RateClass: RateNone,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			}),
		},
		Route{
			Method:    http.MethodGet,
			Pattern:   "/readyz",
			ID:        "systemReadyz",
			Summary:   "Readiness probe",
			Tags:      []string{"system"},
			Public:    true,
			Audit:     AuditNone,
			RateClass: RateNone,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.ReadyCheck != nil {
					if err := deps.ReadyCheck(r.Context()); err != nil {
						WriteProblem(w, r, errs.Wrap(errs.KindBusy, "not_ready", "service is not ready", err))
						return
					}
				}
				WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			}),
		},
	)

	var cachedOpenAPI []byte
	routes = append(routes, Route{
		Method:     http.MethodGet,
		Pattern:    "/openapi.json",
		ID:         "getOpenAPI",
		Summary:    "Generated OpenAPI 3.1 specification",
		Tags:       []string{"system"},
		Permission: authz.PermSystemRead,
		Audit:      AuditNone,
		RateClass:  RateDefault,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cachedOpenAPI == nil {
				doc, err := GenerateOpenAPI(reg, deps.OpenAPIInfo)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				cachedOpenAPI = doc
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cachedOpenAPI)
		}),
	})

	if deps.Metrics != nil {
		routes = append(routes, Route{
			Method:     http.MethodGet,
			Pattern:    "/metrics",
			ID:         "getMetrics",
			Summary:    "Prometheus exposition metrics",
			Tags:       []string{"system"},
			Permission: authz.PermMetricsRead,
			Audit:      AuditNone,
			RateClass:  RateDefault,
			Handler:    deps.Metrics.Handler(),
		})
	}
	return reg.Register(routes...)
}

func buildRouteChain(rt Route, deps Dependencies, trusted []netip.Prefix) http.Handler {
	h := rt.Handler
	h = wrapAudit(rt, deps, trusted, h)
	h = wrapIdempotency(rt, deps, h)
	h = wrapAuthorization(rt, deps, trusted, h)
	h = wrapCSRF(rt, deps, h)
	h = wrapAuthentication(rt, deps, trusted, h)
	h = wrapRateLimit(rt, deps, trusted, h)
	h = wrapSecurityHeaders(deps, h)
	h = wrapTracing(rt, deps, h)
	h = wrapAccessLog(rt, deps, trusted, h)
	h = wrapRequestID(deps, h)
	h = wrapRecover(deps, h)
	return h
}

type accessLogMetaKey struct{}

type accessLogMeta struct {
	principalID   string
	principalName string
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *statusCaptureWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func wrapAccessLog(rt Route, deps Dependencies, trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.Logger == nil {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		meta := &accessLogMeta{}
		sw := &statusCaptureWriter{ResponseWriter: w}
		ctx := context.WithValue(r.Context(), accessLogMetaKey{}, meta)
		next.ServeHTTP(sw, r.WithContext(ctx))

		code := sw.status
		if code == 0 {
			code = http.StatusOK
		}
		durMs := float64(time.Since(start).Microseconds()) / 1000.0
		clientIP := extractClientIP(r, trusted)
		attrs := []any{
			"method", r.Method,
			"path", r.URL.Path,
			"route", rt.ID,
			"status", code,
			"bytes", sw.bytes,
			"duration_ms", durMs,
			"client_ip", clientIP,
		}
		if meta.principalName != "" {
			attrs = append(attrs, "principal", meta.principalName)
		}
		if meta.principalID != "" {
			attrs = append(attrs, "principal_id", meta.principalID)
		}
		switch {
		case code >= 500:
			deps.Logger.ErrorContext(ctx, "http request", attrs...)
		case code >= 400:
			deps.Logger.WarnContext(ctx, "http request", attrs...)
		case rt.Pattern == "/livez" || rt.Pattern == "/readyz" || rt.Pattern == "/metrics":
			deps.Logger.DebugContext(ctx, "http request", attrs...)
		default:
			deps.Logger.InfoContext(ctx, "http request", attrs...)
		}
	})
}

type tracingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *tracingResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *tracingResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *tracingResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *tracingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func wrapTracing(rt Route, deps Dependencies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.Telemetry == nil || !deps.Telemetry.Enabled() {
			next.ServeHTTP(w, r)
			return
		}
		ctx := telemetry.ExtractHTTP(r.Context(), r.Header)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		ctx, sp := deps.Telemetry.StartSpan(ctx, r.Method+" "+rt.Pattern, telemetry.SpanKindServer,
			telemetry.AttrString("http.request.method", r.Method),
			telemetry.AttrString("http.route", rt.Pattern),
			telemetry.AttrString("url.scheme", scheme),
		)
		tw := &tracingResponseWriter{ResponseWriter: w}
		defer func() {
			code := tw.status
			if code == 0 {
				code = http.StatusOK
			}
			if code >= 500 {
				sp.SetStatus(telemetry.StatusError, http.StatusText(code))
			} else {
				sp.SetStatus(telemetry.StatusOK, "")
			}
			sp.End(telemetry.AttrInt("http.response.status_code", int64(code)))
		}()
		next.ServeHTTP(tw, r.WithContext(ctx))
	})
}

func wrapRecover(deps Dependencies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if deps.Logger != nil {
					deps.Logger.Error("http handler panic",
						"request_id", logging.RequestID(r.Context()),
						"method", r.Method,
						"path", r.URL.Path,
						"panic", fmt.Sprintf("%T", rec),
					)
				}
				WriteProblem(w, r, errs.New(errs.KindInternal, "internal_panic", "internal server error"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func wrapRequestID(deps Dependencies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := sanitizeRequestID(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			if u, err := deps.IDGen.New(); err == nil {
				reqID = u.String()
			}
		}
		if reqID != "" {
			w.Header().Set("X-Request-Id", reqID)
		}
		if deps.Version != "" {
			w.Header().Set("X-JoyConnect-Version", deps.Version)
		}
		ctx := logging.WithRequestID(r.Context(), reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func wrapSecurityHeaders(deps Dependencies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applySecurityHeaders(w.Header(), r, deps.AllowedOrigins)
		next.ServeHTTP(w, r)
	})
}

func applySecurityHeaders(hdr http.Header, r *http.Request, allowedOrigins []string) {
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Cross-Origin-Opener-Policy", "same-origin")
	hdr.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	hdr.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	if r.TLS != nil {
		hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && isOriginAllowed(origin, allowedOrigins) {
		hdr.Set("Access-Control-Allow-Origin", origin)
		hdr.Set("Vary", "Origin")
		hdr.Set("Access-Control-Allow-Credentials", "true")
		hdr.Set("Access-Control-Expose-Headers", "ETag, X-Request-Id, Idempotent-Replay")
		if r.Method == http.MethodOptions {
			hdr.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			hdr.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token, X-Request-Id, X-Access-Reason, If-Match, Idempotency-Key")
			hdr.Set("Access-Control-Max-Age", "600")
		}
	}
}

func wrapRateLimit(rt Route, deps Dependencies, trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.Limiter == nil || rt.RateClass == RateNone {
			next.ServeHTTP(w, r)
			return
		}
		ip := extractClientIP(r, trusted)
		switch rt.RateClass {
		case RateLogin:
			if ok, retry := deps.Limiter.AllowLoginIP(ip); !ok {
				WriteProblem(w, r, &auth.RateLimitError{
					Err:        errs.New(errs.KindRateLimited, "rate_limited", "rate limit exceeded"),
					RetryAfter: retry,
				})
				return
			}
		default:
			key := "ip:" + ip
			scope := auth.RateScopePrincipal
			if rt.RateClass == RateExport {
				scope = auth.RateScopeExport
			}
			// If bearer token is supplied, pre-key by validated token id before credential lookup.
			if hdr := r.Header.Get("Authorization"); hdr != "" {
				if id, _, err := auth.ParseBearerHeader(hdr); err == nil {
					key = "tok:" + id
				}
			}
			if ok, retry := deps.Limiter.Allow(scope, key); !ok {
				WriteProblem(w, r, &auth.RateLimitError{
					Err:        errs.New(errs.KindRateLimited, "rate_limited", "rate limit exceeded"),
					RetryAfter: retry,
				})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func wrapAuthentication(rt Route, deps Dependencies, trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.Public {
			ctx := WithAuthContext(r.Context(), AuthContext{AuthMethod: "public"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if deps.Auth == nil {
			WriteProblem(w, r, errs.New(errs.KindInternal, "missing_auth_service", "authentication service is not configured"))
			return
		}

		ip := extractClientIP(r, trusted)
		var ac AuthContext
		if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); authHdr != "" {
			tok, principal, err := deps.Auth.AuthenticateAPIToken(r.Context(), authHdr, ip)
			if err != nil {
				WriteProblem(w, r, err)
				return
			}
			ac = AuthContext{
				Principal:  principal,
				Token:      &tok,
				AuthMethod: "token",
				stepUpFn: func(action string) error {
					if deps.Auth != nil && deps.Auth.RequiresStepUp(action) {
						return errs.New(errs.KindForbidden, "step_up_token_forbidden", fmt.Sprintf("API tokens cannot perform step-up protected action %s", action))
					}
					return nil
				},
			}
		} else {
			cookie, err := r.Cookie(auth.SessionCookieName)
			if err != nil || strings.TrimSpace(cookie.Value) == "" {
				WriteProblem(w, r, errs.New(errs.KindUnauthenticated, "unauthenticated", "authentication required"))
				return
			}
			expectedApp := resolveRequestAppFromTLS(r, deps.TrustedBFFCerts, deps.ExpectedApp)
			sess, principal, err := deps.Auth.AuthenticateSession(r.Context(), cookie.Value, expectedApp)
			if err != nil {
				WriteProblem(w, r, err)
				return
			}
			if sess.MustChangePassword {
				if rt.Pattern != "/api/v1/auth/me" && rt.Pattern != "/api/v1/auth/logout" && rt.Pattern != "/api/v1/me/password" {
					WriteProblem(w, r, errs.New(errs.KindForbidden, "password_change_required", "password change required before accessing this resource"))
					return
				}
			} else if sess.Restricted && !rt.AllowRestricted {
				WriteProblem(w, r, errs.New(errs.KindForbidden, "mfa_enrollment_required", "restricted session requires MFA enrollment"))
				return
			}
			sessCopy := sess
			ac = AuthContext{
				Principal:  principal,
				Session:    &sessCopy,
				AuthMethod: "session",
				Restricted: sess.Restricted,
				stepUpFn: func(action string) error {
					return deps.Auth.CheckStepUp(&sessCopy, action)
				},
			}
		}

		// Enforce principal-scoped bucket once principal identity is known.
		if deps.Limiter != nil && rt.RateClass != RateNone && rt.RateClass != RateLogin {
			scope := auth.RateScopePrincipal
			if rt.RateClass == RateExport {
				scope = auth.RateScopeExport
			}
			if ok, retry := deps.Limiter.Allow(scope, "principal:"+ac.Principal.ID); !ok {
				WriteProblem(w, r, &auth.RateLimitError{
					Err:        errs.New(errs.KindRateLimited, "rate_limited", "rate limit exceeded"),
					RetryAfter: retry,
				})
				return
			}
		}

		ctx := WithAuthContext(r.Context(), ac)
		if meta, ok := r.Context().Value(accessLogMetaKey{}).(*accessLogMeta); ok && meta != nil {
			meta.principalID = ac.Principal.ID
			meta.principalName = ac.Principal.Name
		}
		ctx = logging.WithPrincipal(ctx, logging.PrincipalInfo{
			ID:   ac.Principal.ID,
			Name: ac.Principal.Name,
			Type: ac.Principal.Type,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func wrapCSRF(rt Route, deps Dependencies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.Public {
			next.ServeHTTP(w, r)
			return
		}
		ac, ok := AuthFromContext(r.Context())
		if !ok || ac.AuthMethod != "session" || ac.Session == nil {
			next.ServeHTTP(w, r)
			return
		}
		if err := auth.ValidateCSRF(r, *ac.Session, deps.AllowedOrigins); err != nil {
			WriteProblem(w, r, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func wrapAuthorization(rt Route, deps Dependencies, trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.Public || rt.AuthenticatedOnly {
			next.ServeHTTP(w, r)
			return
		}
		if deps.Authz == nil {
			WriteProblem(w, r, errs.New(errs.KindInternal, "missing_authz_evaluator", "authorization evaluator is not configured"))
			return
		}
		ac, ok := AuthFromContext(r.Context())
		if !ok {
			WriteProblem(w, r, errs.New(errs.KindUnauthenticated, "unauthenticated", "authentication required"))
			return
		}

		res := authz.Resource{Kind: rt.ResourceKind}
		if res.Kind == "" {
			res.Kind = authz.ResourceGlobal
		}
		if rt.ScopeResolver != nil {
			resolved, err := rt.ScopeResolver(r)
			if err != nil {
				WriteProblem(w, r, err)
				return
			}
			res = resolved
		}

		if err := deps.Authz.Authorize(ac.Principal, rt.Permission, res); err != nil {
			// Collection/create/validate/import endpoints for flows defer target tag/group/id scope
			// enforcement to row filtering or parsed-payload authorization inside the handler.
			allowScopedCollection := rt.ScopeResolver == nil && res.Kind == authz.ResourceFlow && (rt.Permission == authz.PermFlowRead || rt.Permission == authz.PermFlowWrite) && deps.Authz.HoldsPermission(ac.Principal, rt.Permission)
			if !allowScopedCollection {
				if deps.Audit != nil {
					_ = deps.Audit.RecordAsync(audit.NewAuthzDeniedEvent(
						actorTypeOrDefault(ac.Principal.Type),
						ac.Principal.ID,
						ac.Principal.Name,
						extractClientIP(r, trusted),
						logging.RequestID(r.Context()),
						string(res.Kind),
						res.FlowID,
						res.FlowID,
						string(rt.Permission),
					))
				}
				WriteProblem(w, r, err)
				return
			}
		}

		if err := deps.Authz.CheckAccessReason(rt.Permission, r.Header.Get("X-Access-Reason")); err != nil {
			WriteProblem(w, r, err)
			return
		}
		for _, stepAction := range stepUpActionsForRoute(rt) {
			if err := CheckStepUp(r.Context(), stepAction); err != nil {
				WriteProblem(w, r, err)
				return
			}
		}
		if deps.Approvals != nil {
			if action := fourEyesActionForRoute(deps.Authz, rt); action != "" {
				var body []byte
				if r.Body != nil {
					var bErr error
					body, bErr = readBoundedBody(r.Body, int64(deps.APIConfig.MaxBody))
					if bErr != nil {
						WriteProblem(w, r, bErr)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				payloadHash := ops.PayloadSHA256(body)
				if _, err := deps.Approvals.Consume(
					r.Context(),
					r.Header.Get("X-Approval-Id"),
					action,
					string(res.Kind),
					res.FlowID,
					payloadHash,
				); err != nil {
					WriteProblem(w, r, err)
					return
				}
			}
		}

		ac.ScopeFilter = deps.Authz.ScopeFilter(ac.Principal, rt.Permission)
		next.ServeHTTP(w, r.WithContext(WithAuthContext(r.Context(), ac)))
	})
}

func wrapIdempotency(rt Route, deps Dependencies, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rt.Idempotent || deps.Idempotency == nil {
			next.ServeHTTP(w, r)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}

		ac, ok := AuthFromContext(r.Context())
		if !ok || ac.Principal.ID == "" {
			next.ServeHTTP(w, r)
			return
		}

		body, err := readBoundedBody(r.Body, int64(deps.APIConfig.MaxBody))
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		reqHash := HashIdempotentRequestWithQuery(r.Method, r.URL.Path, r.URL.RawQuery, body)

		rec, found, err := deps.Idempotency.Lookup(r.Context(), ac.Principal.ID, rt.ID, key, reqHash)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		if found {
			for k, v := range rec.Headers {
				w.Header().Set(k, v)
			}
			w.Header().Set("Idempotent-Replay", "true")
			if rec.StatusCode == 0 {
				rec.StatusCode = http.StatusOK
			}
			w.WriteHeader(rec.StatusCode)
			_, _ = w.Write(rec.Body)
			return
		}

		capW := newCaptureResponseWriter()
		next.ServeHTTP(capW, r)

		if capW.status < http.StatusInternalServerError {
			hdrCopy := make(map[string]string)
			for _, k := range []string{"Content-Type", "Location", "ETag"} {
				if v := capW.header.Get(k); v != "" {
					hdrCopy[k] = v
				}
			}
			if saveErr := deps.Idempotency.Save(r.Context(), IdempotencyRecord{
				PrincipalID: ac.Principal.ID,
				RouteID:     rt.ID,
				Key:         key,
				RequestHash: reqHash,
				StatusCode:  capW.status,
				Headers:     hdrCopy,
				Body:        capW.buf.Bytes(),
			}); saveErr != nil {
				WriteProblem(w, r, saveErr)
				return
			}
		}
		capW.writeTo(w)
	})
}

const (
	maxAuditBodyBytes     = 64 << 10
	maxAuditParamDepth    = 6
	maxAuditParamKeys     = 32
	maxAuditParamSlice    = 25
	maxAuditParamStrRunes = 256
)

type restoredReadCloser struct {
	io.Reader
	io.Closer
}

func isSensitiveAuditParamKey(key string, rt Route) bool {
	lk := strings.ToLower(key)
	for _, needle := range []string{
		"password", "passwd", "passphrase", "secret", "token", "payload", "raw",
		"content", "authorization", "cookie", "private_key", "privatekey",
		"master_key", "api_key", "apikey", "access_key", "signing_key",
		"credential", "csrf", "session_id", "recovery_code", "totp",
		"dsn", "keytab", "pin_sha256", "cert_pem", "key_pem", "setup_token",
	} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	if lk == "value" && (rt.AuditAction == "secret.put" || strings.HasPrefix(rt.Pattern, "/api/v1/secrets")) {
		return true
	}
	if lk == "code" && (strings.Contains(rt.AuditAction, "totp") || strings.HasPrefix(rt.Pattern, "/api/v1/me/mfa")) {
		return true
	}
	if lk == "headers" && strings.HasPrefix(rt.Pattern, "/api/v1/connections") {
		return true
	}
	if lk == "message" && strings.HasPrefix(rt.AuditAction, "debug.") {
		return true
	}
	return false
}

func sanitizeAuditString(s string) string {
	scrubbed := logging.ScrubText(s)
	runes := []rune(scrubbed)
	if len(runes) > maxAuditParamStrRunes {
		return string(runes[:maxAuditParamStrRunes]) + "… [truncated]"
	}
	return scrubbed
}

func sanitizeAuditParamValue(v any, rt Route, depth int) any {
	if depth >= maxAuditParamDepth {
		return "[truncated]"
	}
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		truncated := len(keys) > maxAuditParamKeys
		if truncated {
			keys = keys[:maxAuditParamKeys]
		}
		out := make(map[string]any, len(keys)+1)
		for _, k := range keys {
			if isSensitiveAuditParamKey(k, rt) {
				out[k] = logging.RedactedValue
				continue
			}
			out[k] = sanitizeAuditParamValue(tv[k], rt, depth+1)
		}
		if truncated {
			out["_truncated_keys"] = len(tv) - maxAuditParamKeys
		}
		return out
	case []any:
		limit := len(tv)
		truncated := limit > maxAuditParamSlice
		if truncated {
			limit = maxAuditParamSlice
		}
		out := make([]any, 0, limit+1)
		for i := 0; i < limit; i++ {
			out = append(out, sanitizeAuditParamValue(tv[i], rt, depth+1))
		}
		if truncated {
			out = append(out, fmt.Sprintf("… [%d more items]", len(tv)-limit))
		}
		return out
	case string:
		return sanitizeAuditString(tv)
	default:
		return v
	}
}

func extractAuditQueryParams(r *http.Request, rt Route) map[string]any {
	q := r.URL.Query()
	if len(q) == 0 {
		return nil
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	truncated := len(keys) > maxAuditParamKeys
	if truncated {
		keys = keys[:maxAuditParamKeys]
	}
	out := make(map[string]any, len(keys)+1)
	for _, k := range keys {
		if isSensitiveAuditParamKey(k, rt) {
			out[k] = logging.RedactedValue
			continue
		}
		vals := q[k]
		if len(vals) == 1 {
			out[k] = sanitizeAuditString(vals[0])
			continue
		}
		limit := len(vals)
		if limit > maxAuditParamSlice {
			limit = maxAuditParamSlice
		}
		cleanVals := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			cleanVals = append(cleanVals, sanitizeAuditString(vals[i]))
		}
		out[k] = cleanVals
	}
	if truncated {
		out["_truncated_keys"] = len(q) - maxAuditParamKeys
	}
	return out
}

func peekAuditBodyParams(r *http.Request, rt Route) (any, bool) {
	if r.Body == nil {
		return nil, false
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch {
		return nil, false
	}
	if checkJSONContentType(r.Header.Get("Content-Type")) != nil {
		return nil, false
	}
	origBody := r.Body
	peeked, _ := io.ReadAll(io.LimitReader(origBody, maxAuditBodyBytes+1))
	r.Body = restoredReadCloser{
		Reader: io.MultiReader(bytes.NewReader(peeked), origBody),
		Closer: origBody,
	}
	if len(peeked) == 0 {
		return nil, false
	}
	if len(peeked) > maxAuditBodyBytes {
		return nil, true
	}
	dec := json.NewDecoder(bytes.NewReader(peeked))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, false
	}
	return sanitizeAuditParamValue(parsed, rt, 0), false
}

func extractAuditTargetAndFlow(r *http.Request, rt Route) (targetID, flowID string) {
	if strings.HasPrefix(rt.Pattern, "/api/v1/flows/{id}") {
		flowID = strings.TrimSpace(r.PathValue("id"))
	}
	if flowID == "" {
		flowID = strings.TrimSpace(r.PathValue("flow_id"))
	}
	if flowID == "" {
		flowID = strings.TrimSpace(r.URL.Query().Get("flow_id"))
	}
	for _, key := range []string{"mid", "name", "id"} {
		if v := strings.TrimSpace(r.PathValue(key)); v != "" {
			targetID = v
			break
		}
	}
	return targetID, flowID
}

func wrapAudit(rt Route, deps Dependencies, trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.Audit == AuditNone || rt.Audit == AuditUnset || deps.Audit == nil {
			next.ServeHTTP(w, r)
			return
		}

		queryParams := extractAuditQueryParams(r, rt)
		bodyParams, bodyTruncated := peekAuditBodyParams(r, rt)
		targetID, flowID := extractAuditTargetAndFlow(r, rt)

		buildEvent := func(status int) audit.Event {
			ac, _ := AuthFromContext(r.Context())
			actorType := actorTypeOrDefault(ac.Principal.Type)
			actorID := ac.Principal.ID
			actorName := ac.Principal.Name
			if actorID == "" {
				actorType = "system"
				actorID = "anonymous"
				actorName = "anonymous"
			}
			action := rt.AuditAction
			if action == "" {
				action = rt.ID
			}
			targetType := string(rt.ResourceKind)
			if targetType == "" {
				targetType = "global"
			}
			outcome := audit.OutcomeSuccess
			if status == http.StatusForbidden || status == http.StatusUnauthorized {
				outcome = audit.OutcomeDenied
			} else if status >= http.StatusBadRequest {
				outcome = audit.OutcomeError
			}
			detail := map[string]any{
				"method": r.Method,
				"path":   r.URL.Path,
				"status": status,
			}
			if len(queryParams) > 0 {
				detail["query"] = queryParams
			}
			if bodyParams != nil {
				detail["params"] = bodyParams
			} else if bodyTruncated {
				detail["params_truncated"] = true
			}
			return audit.Event{
				ActorType:  actorType,
				ActorID:    actorID,
				ActorName:  actorName,
				IP:         extractClientIP(r, trusted),
				RequestID:  logging.RequestID(r.Context()),
				Action:     action,
				TargetType: targetType,
				TargetID:   targetID,
				FlowID:     flowID,
				Outcome:    outcome,
				Reason:     strings.TrimSpace(r.Header.Get("X-Access-Reason")),
				Detail:     detail,
			}
		}

		if rt.Audit == AuditSyncFailClosed {
			capW := newCaptureResponseWriter()
			next.ServeHTTP(capW, r)
			ev := buildEvent(capW.status)
			if _, err := deps.Audit.RecordSync(r.Context(), ev); err != nil {
				WriteProblem(w, r, err)
				return
			}
			capW.writeTo(w)
			return
		}

		recW := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(recW, r)
		ev := buildEvent(recW.status)
		switch rt.Audit {
		case AuditSync:
			_, _ = deps.Audit.RecordSync(r.Context(), ev)
		case AuditAsync:
			_ = deps.Audit.RecordAsync(ev)
		}
	})
}

type captureResponseWriter struct {
	header http.Header
	buf    bytes.Buffer
	status int
}

func newCaptureResponseWriter() *captureResponseWriter {
	return &captureResponseWriter{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (c *captureResponseWriter) Header() http.Header { return c.header }
func (c *captureResponseWriter) WriteHeader(code int) {
	c.status = code
}
func (c *captureResponseWriter) Write(p []byte) (int, error) {
	return c.buf.Write(p)
}
func (c *captureResponseWriter) writeTo(w http.ResponseWriter) {
	dst := w.Header()
	for k, vals := range c.header {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	w.WriteHeader(c.status)
	_, _ = w.Write(c.buf.Bytes())
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return ""
		}
	}
	return s
}

func parseTrustedPrefixes(cidrs []string) []netip.Prefix {
	var out []netip.Prefix
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pfx)
		} else if addr, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
		}
	}
	return out
}

func extractClientIP(r *http.Request, trusted []netip.Prefix) string {
	if r == nil {
		return ""
	}
	remote := stripPort(r.RemoteAddr)
	if len(trusted) > 0 {
		if addr, err := netip.ParseAddr(remote); err == nil {
			addr = addr.Unmap()
			if ipInPrefixes(addr, trusted) {
				var entries []string
				for _, hdr := range r.Header.Values("X-Forwarded-For") {
					for _, part := range strings.Split(hdr, ",") {
						if s := strings.TrimSpace(part); s != "" {
							entries = append(entries, s)
						}
					}
				}
				// Walk right-to-left skipping trusted proxy hops (H-1).
				for i := len(entries) - 1; i >= 0; i-- {
					cand := stripPort(entries[i])
					parsed, pErr := netip.ParseAddr(cand)
					if pErr != nil {
						continue
					}
					parsed = parsed.Unmap()
					if ipInPrefixes(parsed, trusted) {
						continue
					}
					return parsed.String()
				}
			}
		}
	}
	return remote
}

func ipInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func stripPort(raw string) string {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}

func isOriginAllowed(origin string, allowed []string) bool {
	for _, a := range allowed {
		t := strings.TrimSpace(a)
		if t != "" && t != "*" && strings.EqualFold(t, origin) {
			return true
		}
	}
	return false
}

func stepUpActionsForRoute(rt Route) []string {
	var out []string
	seen := make(map[string]struct{}, 4)
	add := func(a string) {
		a = strings.TrimSpace(a)
		if a == "" {
			return
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	switch rt.Permission {
	case authz.PermMessageReadContent:
		add("message:read_content")
	case authz.PermSecretWrite:
		add("secrets:write")
	}
	if rt.Pattern == "/api/v1/approvals/{id}/approve" || rt.Pattern == "/api/v1/approvals/{id}/reject" {
		add("approvals")
	}
	if rt.Permission != "" {
		add(string(rt.Permission))
	}
	if rt.AuditAction != "" {
		add(rt.AuditAction)
	}
	return out
}

func fourEyesActionForRoute(eval *authz.Evaluator, rt Route) string {
	if eval == nil {
		return ""
	}
	if rt.Permission != "" && eval.RequiresFourEyes(string(rt.Permission)) {
		return string(rt.Permission)
	}
	if rt.AuditAction != "" && eval.RequiresFourEyes(rt.AuditAction) {
		return rt.AuditAction
	}
	return ""
}

func actorTypeOrDefault(t string) string {
	if t == "" {
		return "user"
	}
	return t
}

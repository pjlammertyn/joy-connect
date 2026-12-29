// SPDX-License-Identifier: MPL-2.0

package guibff

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/api"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const bffCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// Options configures a standalone GUI BFF HTTP handler.
type Options struct {
	Config            config.BFFConfig
	Assets            fs.FS
	UpstreamTransport http.RoundTripper
	Logger            *slog.Logger
}

// NewUpstreamTransport constructs an HTTPS/mTLS HTTP transport targeting cfg (SPEC §10, api.md §3.3).
func NewUpstreamTransport(cfg config.BFFEngineConfig) (*http.Transport, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errs.New(errs.KindValidation, "invalid_engine_url", fmt.Sprintf("invalid engine.url %q", cfg.URL))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, errs.New(errs.KindValidation, "invalid_engine_url_scheme", fmt.Sprintf("unsupported engine.url scheme %q", u.Scheme))
	}
	if scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, errs.New(errs.KindValidation, "tls_required", "plain http:// engine.url is allowed only on loopback hosts")
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: strings.TrimSpace(cfg.ServerName),
	}
	if cfg.TLS.CertFile != "" || cfg.TLS.KeyFile != "" {
		if cfg.TLS.CertFile == "" || cfg.TLS.KeyFile == "" {
			return nil, errs.New(errs.KindValidation, "incomplete_client_tls", "engine.tls.cert_file and key_file must both be specified")
		}
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "client_tls_load_failed", "load BFF client mTLS certificate", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if cfg.TLS.ClientCAFile != "" {
		caPEM, err := os.ReadFile(cfg.TLS.ClientCAFile)
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "engine_ca_read_failed", "read engine CA file", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errs.New(errs.KindValidation, "engine_ca_parse_failed", "no valid certificates in engine CA file")
		}
		tlsCfg.RootCAs = pool
	}

	base := http.DefaultTransport.(*http.Transport).Clone()
	base.TLSClientConfig = tlsCfg
	return base, nil
}

// NewHandler creates the hardened SPA + mTLS reverse-proxy handler for joy-connect-designer or joy-connect-viewer.
func NewHandler(opts Options) (http.Handler, error) {
	app := strings.ToLower(strings.TrimSpace(opts.Config.App))
	if app != "designer" && app != "viewer" {
		return nil, errs.New(errs.KindValidation, "invalid_bff_app", fmt.Sprintf("invalid app %q (expected designer or viewer)", opts.Config.App))
	}
	if opts.Assets == nil {
		return nil, errs.New(errs.KindValidation, "nil_spa_assets", "embedded SPA assets filesystem must not be nil")
	}
	if _, err := fs.Stat(opts.Assets, "index.html"); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "missing_index_html", "SPA assets missing index.html", err)
	}

	targetURL, err := url.Parse(strings.TrimSpace(opts.Config.Engine.URL))
	if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
		return nil, errs.New(errs.KindValidation, "invalid_engine_url", fmt.Sprintf("invalid engine.url %q", opts.Config.Engine.URL))
	}

	tr := opts.UpstreamTransport
	if tr == nil {
		var err error
		tr, err = NewUpstreamTransport(opts.Config.Engine)
		if err != nil {
			return nil, err
		}
	}

	proxy := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // immediate flush for SSE streams
		Rewrite: func(pr *httputil.ProxyRequest) {
			origHost := pr.In.Host
			origTLS := pr.In.TLS != nil
			clean := path.Clean("/" + pr.In.URL.Path)
			pr.SetURL(targetURL)
			pr.Out.URL.Path = clean
			pr.Out.URL.RawPath = ""
			pr.Out.Header.Del("X-Joy-App")
			pr.Out.Header.Del("X-Forwarded-For")
			if remoteIP, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil && remoteIP != "" {
				pr.Out.Header.Set("X-Forwarded-For", remoteIP)
			}
			rProto := "http"
			if origTLS {
				rProto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", rProto)
			if origin := strings.TrimSpace(pr.Out.Header.Get("Origin")); origin != "" && sameOriginMatchesHostTLS(origin, origHost, origTLS) {
				// Rewrite same-origin browser requests to match the upstream Host for CSRF origin validation.
				pr.Out.Header.Set("Origin", targetURL.Scheme+"://"+targetURL.Host)
			}
			pr.Out.Host = targetURL.Host
		},
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		isTLS := resp.Request != nil && strings.EqualFold(resp.Request.Header.Get("X-Forwarded-Proto"), "https")
		applyBFFSecurityHeadersTLS(resp.Header, isTLS)
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, pErr error) {
		if opts.Logger != nil {
			opts.Logger.Error("bff upstream proxy error",
				"app", app,
				"upstream", targetURL.Host,
				"method", r.Method,
				"path", path.Clean("/"+r.URL.Path),
				"err", pErr.Error(),
			)
		}
		api.WriteProblem(w, r, errs.New(errs.KindBusy, "engine_unavailable", "upstream engine is unreachable"))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		bw := &bffResponseWriter{ResponseWriter: w}
		remoteIP := remoteHostIP(r.RemoteAddr)
		applyBFFSecurityHeaders(bw.Header(), r)

		if hasUnsafePath(r.URL.Path) || (r.URL.RawPath != "" && hasUnsafePath(r.URL.RawPath)) || hasUnsafePath(r.RequestURI) {
			if opts.Logger != nil {
				opts.Logger.Warn("bff rejected unsafe path", "app", app, "method", r.Method, "remote_ip", remoteIP)
			}
			api.WriteProblem(bw, r, errs.New(errs.KindBadRequest, "invalid_path", "malformed or unsafe request path"))
			return
		}
		cleanPath := path.Clean("/" + r.URL.Path)
		kind := classifyBFFPath(cleanPath)

		defer func() {
			if opts.Logger == nil {
				return
			}
			code := bw.status
			if code == 0 {
				code = http.StatusOK
			}
			durMs := float64(time.Since(start).Microseconds()) / 1000.0
			if kind == "sse" {
				opts.Logger.Info("bff sse stream closed",
					"app", app,
					"path", cleanPath,
					"status", code,
					"bytes", bw.bytes,
					"duration_ms", durMs,
					"remote_ip", remoteIP,
				)
				return
			}
			attrs := []any{
				"app", app,
				"kind", kind,
				"method", r.Method,
				"path", cleanPath,
				"status", code,
				"bytes", bw.bytes,
				"duration_ms", durMs,
				"remote_ip", remoteIP,
			}
			switch {
			case code >= 500:
				opts.Logger.Error("bff request", attrs...)
			case code >= 400:
				opts.Logger.Warn("bff request", attrs...)
			case kind == "asset" || kind == "health":
				opts.Logger.Debug("bff request", attrs...)
			default:
				opts.Logger.Info("bff request", attrs...)
			}
		}()

		switch cleanPath {
		case "/livez", "/readyz":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				api.WriteProblem(bw, r, errs.New(errs.KindMethodNotAllowed, "method_not_allowed", "only GET/HEAD allowed"))
				return
			}
			api.WriteJSON(bw, http.StatusOK, map[string]string{"status": "ok", "app": app})
			return
		}

		if isAPIProxyPath(cleanPath) {
			if !IsRouteAllowed(app, r.Method, cleanPath) {
				if opts.Logger != nil {
					opts.Logger.Warn("bff route blocked by policy",
						"app", app,
						"method", r.Method,
						"path", cleanPath,
						"remote_ip", remoteIP,
					)
				}
				api.WriteProblem(bw, r, errs.New(errs.KindForbidden, app+"_route_forbidden", fmt.Sprintf("%s %s is not permitted by %s BFF", r.Method, cleanPath, app)))
				return
			}
			if kind == "sse" && opts.Logger != nil {
				opts.Logger.Info("bff sse stream opened", "app", app, "path", cleanPath, "remote_ip", remoteIP)
			}
			proxy.ServeHTTP(bw, r)
			return
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			api.WriteProblem(bw, r, errs.New(errs.KindMethodNotAllowed, "method_not_allowed", "only GET/HEAD allowed on UI routes"))
			return
		}

		serveSPA(bw, r, opts.Assets, cleanPath)
	}), nil
}

type bffResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *bffResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *bffResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *bffResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *bffResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func classifyBFFPath(cleanPath string) string {
	switch {
	case cleanPath == "/livez" || cleanPath == "/readyz":
		return "health"
	case cleanPath == "/api/v1/events":
		return "sse"
	case isAPIProxyPath(cleanPath):
		return "api"
	case strings.HasPrefix(cleanPath, "/assets/") || path.Ext(cleanPath) != "":
		return "asset"
	default:
		return "spa"
	}
}

func remoteHostIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func serveSPA(w http.ResponseWriter, r *http.Request, assets fs.FS, cleanPath string) {
	rel := strings.TrimPrefix(cleanPath, "/")
	if rel == "" {
		rel = "index.html"
	}

	if info, err := fs.Stat(assets, rel); err == nil && !info.IsDir() {
		if strings.HasPrefix(cleanPath, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		serveFSFile(w, r, assets, rel)
		return
	}

	// Never fall back to index.html for missing static assets or explicit file extensions.
	if strings.HasPrefix(cleanPath, "/assets/") || path.Ext(cleanPath) != "" {
		api.WriteProblem(w, r, errs.New(errs.KindNotFound, "asset_not_found", "requested UI asset not found"))
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	serveFSFile(w, r, assets, "index.html")
}

func serveFSFile(w http.ResponseWriter, r *http.Request, assets fs.FS, name string) {
	f, err := assets.Open(name)
	if err != nil {
		api.WriteProblem(w, r, errs.New(errs.KindNotFound, "asset_not_found", "asset not found"))
		return
	}
	defer f.Close()

	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if rs, ok := f.(io.ReadSeeker); ok {
		info, sErr := f.Stat()
		if sErr == nil {
			http.ServeContent(w, r, name, info.ModTime(), rs)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, f)
	}
}

func applyBFFSecurityHeaders(hdr http.Header, r *http.Request) {
	applyBFFSecurityHeadersTLS(hdr, r != nil && r.TLS != nil)
}

func applyBFFSecurityHeadersTLS(hdr http.Header, isTLS bool) {
	hdr.Set("Content-Security-Policy", bffCSP)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Cross-Origin-Opener-Policy", "same-origin")
	hdr.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	if isTLS {
		hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func sameOriginMatchesHost(origin, targetHost string) bool {
	return sameOriginMatchesHostTLS(origin, targetHost, false)
}

func sameOriginMatchesHostTLS(origin, targetHost string, isTLS bool) bool {
	if strings.TrimSpace(targetHost) == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" {
		return false
	}
	if isTLS {
		if !strings.EqualFold(u.Scheme, "https") {
			return false
		}
	} else if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return strings.EqualFold(u.Host, strings.TrimSpace(targetHost))
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

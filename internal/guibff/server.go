// SPDX-License-Identifier: MPL-2.0

package guibff

import (
	"context"
	"net"
	"net/http"

	"github.com/pjlammertyn/joy-connect/internal/api"
	"github.com/pjlammertyn/joy-connect/internal/config"
)

// Server hosts the HTTPS SPA + mTLS reverse-proxy BFF for joy-connect-designer or joy-connect-viewer.
type Server struct {
	srv     *api.Server
	handler http.Handler
}

// NewServer constructs a hardened BFF Server reusing api.Server TLS and Slowloris protections.
func NewServer(opts Options) (*Server, error) {
	h, err := NewHandler(opts)
	if err != nil {
		return nil, err
	}
	httpCfg := config.HTTPConfig{
		Listen:                 opts.Config.Server.Listen,
		AllowPlaintextLoopback: opts.Config.Server.AllowPlaintextLoopback,
		ReadHeaderTimeout:      opts.Config.Server.ReadHeaderTimeout,
		IdleTimeout:            opts.Config.Server.IdleTimeout,
		MaxHeaderBytes:         opts.Config.Server.MaxHeaderBytes,
		TLS:                    opts.Config.Server.TLS,
	}
	srv, err := api.NewServer(httpCfg, h)
	if err != nil {
		return nil, err
	}
	return &Server{srv: srv, handler: h}, nil
}

// Handler returns the underlying BFF HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAndServe binds the configured listener address and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	return s.srv.ListenAndServe(ctx)
}

// Serve accepts connections on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	return s.srv.Serve(ctx, ln)
}

// ReloadTLS reloads the BFF server's TLS certificate and key pair from disk.
func (s *Server) ReloadTLS() error {
	return s.srv.ReloadTLS()
}

// UseTLS reports whether TLS is configured on this BFF server.
func (s *Server) UseTLS() bool {
	return s.srv.UseTLS()
}

// Shutdown gracefully drains active BFF requests.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

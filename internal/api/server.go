// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/hardening"
)

// CertReloader provides hot-reloadable TLS certificates for http.Server.
type CertReloader struct {
	certFile string
	keyFile  string

	mu   sync.RWMutex
	cert *tls.Certificate
}

// NewCertReloader loads an X.509 certificate and private key from disk.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errs.New(errs.KindValidation, "missing_tls_files", "TLS cert_file and key_file must both be specified")
	}
	cr := &CertReloader{certFile: certFile, keyFile: keyFile}
	if err := cr.Reload(); err != nil {
		return nil, err
	}
	return cr, nil
}

// Reload reads the certificate and key files from disk atomically after verifying key permissions.
func (c *CertReloader) Reload() error {
	if err := hardening.CheckFilePermissions(c.keyFile, false); err != nil {
		return errs.Wrap(errs.KindValidation, "tls_insecure_key_permissions", "TLS private key permissions check failed", err)
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return errs.Wrap(errs.KindValidation, "tls_load_failed", "load TLS certificate key pair", err)
	}
	c.mu.Lock()
	c.cert = &cert
	c.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (c *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cert == nil {
		return nil, errs.New(errs.KindInternal, "tls_no_certificate", "no TLS certificate loaded")
	}
	return c.cert, nil
}

// Server wraps http.Server with TLS enforcement, loopback plaintext guard, and Slowloris limits (api.md §2.1).
type Server struct {
	srv      *http.Server
	reloader *CertReloader
	useTLS   bool
	listen   string

	mu sync.RWMutex
	ln net.Listener
}

// NewServer constructs a hardened HTTPS (or explicit loopback plaintext) Server.
func NewServer(cfg config.HTTPConfig, handler http.Handler) (*Server, error) {
	if handler == nil {
		return nil, errs.New(errs.KindValidation, "nil_http_handler", "HTTP handler must not be nil")
	}
	listen := strings.TrimSpace(cfg.Listen)
	if listen == "" {
		listen = ":8443"
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "invalid_listen_addr", fmt.Sprintf("invalid HTTP listen address %q", listen), err)
	}

	readHeaderTimeout := time.Duration(cfg.ReadHeaderTimeout)
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = 10 * time.Second
	}
	idleTimeout := time.Duration(cfg.IdleTimeout)
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	maxHeaderBytes := int(cfg.MaxHeaderBytes)
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = 64 << 10
	}

	hasCert := strings.TrimSpace(cfg.TLS.CertFile) != "" || strings.TrimSpace(cfg.TLS.KeyFile) != ""
	var reloader *CertReloader
	var tlsCfg *tls.Config

	if hasCert {
		reloader, err = NewCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		}
		if strings.TrimSpace(cfg.TLS.ClientCAFile) != "" {
			caPEM, err := os.ReadFile(cfg.TLS.ClientCAFile)
			if err != nil {
				return nil, errs.Wrap(errs.KindValidation, "tls_client_ca_read", "read client CA file", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				return nil, errs.New(errs.KindValidation, "tls_client_ca_parse", "no valid certificates in client CA file")
			}
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else {
		if !cfg.AllowPlaintextLoopback || !isLoopbackHost(host) {
			return nil, errs.New(errs.KindValidation, "tls_required", "TLS cert_file/key_file are required unless allow_plaintext_loopback=true on a loopback host (127.0.0.1, ::1, localhost)")
		}
	}

	srv := &http.Server{
		Addr:              listen,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	return &Server{
		srv:      srv,
		reloader: reloader,
		useTLS:   hasCert,
		listen:   listen,
	}, nil
}

// ListenAndServe binds the configured TCP address and serves until ctx is cancelled or Shutdown is called.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves HTTP/HTTPS over ln until ctx is cancelled or Shutdown completes.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if s.useTLS {
			errCh <- s.srv.ServeTLS(ln, "", "")
		} else {
			errCh <- s.srv.Serve(ln)
		}
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Addr returns the bound listener address, or "" before Serve begins.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Shutdown gracefully drains active HTTP requests.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

// ReloadTLS reloads the TLS key pair from disk cleanly with zero downtime.
func (s *Server) ReloadTLS() error {
	if s.reloader == nil {
		return errs.New(errs.KindValidation, "tls_not_enabled", "cannot reload TLS on plaintext server")
	}
	return s.reloader.Reload()
}

// UseTLS reports whether TLS is configured on this server.
func (s *Server) UseTLS() bool {
	return s.useTLS
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

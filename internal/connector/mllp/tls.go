// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ClientAuthMode mirrors server mTLS requirements.
type ClientAuthMode string

const (
	ClientAuthNone    ClientAuthMode = "none"
	ClientAuthRequest ClientAuthMode = "request"
	ClientAuthRequire ClientAuthMode = "require"
)

// PeerMatcher matches a verified client certificate by CN, SAN, or leaf/SPKI SHA-256 hex pin.
type PeerMatcher struct {
	CN     string
	SAN    string
	SHA256 string
}

// ServerTLSConfig configures an MLLP TLS/mTLS listener (docs/spec/mllp.md §6.1).
type ServerTLSConfig struct {
	Enabled          bool
	CertPEM          []byte
	KeyPEM           []byte
	CertFile         string
	KeyFile          string
	MinVersion       string // "1.2" | "1.3"
	MaxVersion       string // "1.2" | "1.3"
	CipherSuites     []string
	ClientAuth       ClientAuthMode
	ClientCAPEM      []byte
	ClientCAFile     string
	AllowPeers       []PeerMatcher
	HandshakeTimeout time.Duration
}

// ClientTLSConfig configures an MLLP outbound/upstream TLS client (docs/spec/mllp.md §6.2).
type ClientTLSConfig struct {
	Enabled            bool
	CAPEM              []byte
	CAFile             string
	ServerName         string
	ClientCertPEM      []byte
	ClientKeyPEM       []byte
	ClientCertFile     string
	ClientKeyFile      string
	MinVersion         string
	MaxVersion         string
	CipherSuites       []string
	PinSHA256          []string
	InsecureSkipVerify bool
	IUnderstand        bool
	HandshakeTimeout   time.Duration
}

// PeerInfo captures negotiated TLS metadata for SourceMap / Health reporting.
type PeerInfo struct {
	Enabled    bool
	Version    string
	Cipher     string
	PeerCN     string
	PeerSAN    string
	PeerSHA256 string
}

var (
	ErrInsecureWithoutConsent = errors.New("mllp: tls.insecure_skip_verify requires tls.i_understand=true")
	ErrWeakCipherSuite        = errors.New("mllp: weak or unsupported TLS cipher suite requested")
	ErrInvalidTLSVersion      = errors.New("mllp: unsupported TLS version (only 1.2 and 1.3 allowed)")
	ErrPeerNotAllowed         = errors.New("mllp: client certificate not matched by allow_peers")
	ErrPinMismatch            = errors.New("mllp: server certificate pin_sha256 mismatch")
)

var allowedTLS12Ciphers = map[string]uint16{
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305":  tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":   tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":   tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305":    tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
}

func defaultTLS12CipherIDs() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	}
}

func parseTLSVersion(s string, def uint16) (uint16, error) {
	switch strings.TrimSpace(s) {
	case "":
		return def, nil
	case "1.2", "TLS1.2":
		return tls.VersionTLS12, nil
	case "1.3", "TLS1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidTLSVersion, s)
	}
}

func resolveCipherSuites(names []string) ([]uint16, error) {
	if len(names) == 0 {
		return defaultTLS12CipherIDs(), nil
	}
	ids := make([]uint16, 0, len(names))
	for _, n := range names {
		id, ok := allowedTLS12Ciphers[strings.TrimSpace(n)]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrWeakCipherSuite, n)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func loadKeyPair(certPEM, keyPEM []byte, certFile, keyFile string) (tls.Certificate, *x509.Certificate, error) {
	var err error
	if len(certPEM) == 0 && certFile != "" {
		certPEM, err = os.ReadFile(certFile) // #nosec G304 -- operator-configured TLS certificate file path
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("read cert %q: %w", certFile, err)
		}
	}
	if len(keyPEM) == 0 && keyFile != "" {
		keyPEM, err = os.ReadFile(keyFile) // #nosec G304 -- operator-configured TLS key file path
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("read key %q: %w", keyFile, err)
		}
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return tls.Certificate{}, nil, errors.New("mllp: missing TLS certificate or private key")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load TLS key pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	pair.Leaf = leaf
	return pair, leaf, nil
}

func loadCertPool(pemBytes []byte, file string) (*x509.CertPool, *x509.Certificate, error) {
	var err error
	if len(pemBytes) == 0 && file != "" {
		pemBytes, err = os.ReadFile(file) // #nosec G304 -- operator-configured TLS CA file path
		if err != nil {
			return nil, nil, fmt.Errorf("read CA %q: %w", file, err)
		}
	}
	if len(pemBytes) == 0 {
		return nil, nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, nil, errors.New("mllp: CA bundle contains no valid certificates")
	}
	// Best-effort earliest expiry tracking from first cert
	var firstLeaf *x509.Certificate
	if blk, _ := pemDecodeFirstCert(pemBytes); blk != nil {
		firstLeaf = blk
	}
	return pool, firstLeaf, nil
}

func pemDecodeFirstCert(pemBytes []byte) (*x509.Certificate, error) {
	pool := x509.NewCertPool()
	_ = pool
	// Avoid importing encoding/pem twice if not needed? Wait encoding/pem is stdlib and clean:
	return parseFirstCertPEM(pemBytes)
}

func buildServerTLSConfig(cfg ServerTLSConfig, onReject func(reason string)) (*tls.Config, time.Time, error) {
	minV, err := parseTLSVersion(cfg.MinVersion, tls.VersionTLS12)
	if err != nil {
		return nil, time.Time{}, err
	}
	maxV, err := parseTLSVersion(cfg.MaxVersion, tls.VersionTLS13)
	if err != nil {
		return nil, time.Time{}, err
	}
	if minV > maxV {
		return nil, time.Time{}, fmt.Errorf("%w: min_version > max_version", ErrInvalidTLSVersion)
	}
	ciphers, err := resolveCipherSuites(cfg.CipherSuites)
	if err != nil {
		return nil, time.Time{}, err
	}
	cert, leaf, err := loadKeyPair(cfg.CertPEM, cfg.KeyPEM, cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, time.Time{}, err
	}

	var clientAuth tls.ClientAuthType
	switch cfg.ClientAuth {
	case "", ClientAuthNone:
		clientAuth = tls.NoClientCert
	case ClientAuthRequest:
		clientAuth = tls.VerifyClientCertIfGiven
	case ClientAuthRequire:
		clientAuth = tls.RequireAndVerifyClientCert
	default:
		return nil, time.Time{}, fmt.Errorf("mllp: unknown client_auth %q", cfg.ClientAuth)
	}

	caPool, _, err := loadCertPool(cfg.ClientCAPEM, cfg.ClientCAFile)
	if err != nil {
		return nil, time.Time{}, err
	}
	if (clientAuth == tls.RequireAndVerifyClientCert || clientAuth == tls.VerifyClientCertIfGiven) && caPool == nil {
		return nil, time.Time{}, errors.New("mllp: client_auth=require/request requires client CA bundle")
	}
	if len(cfg.AllowPeers) > 0 && cfg.ClientAuth != ClientAuthRequire {
		return nil, time.Time{}, errors.New("mllp: allow_peers requires client_auth=require")
	}

	allow := append([]PeerMatcher(nil), cfg.AllowPeers...)
	tc := &tls.Config{
		MinVersion:   minV,
		MaxVersion:   maxV,
		CipherSuites: ciphers,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   clientAuth,
		ClientCAs:    caPool,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(allow) == 0 {
				return nil
			}
			if len(cs.PeerCertificates) == 0 {
				if onReject != nil {
					onReject("allow_peers")
				}
				return ErrPeerNotAllowed
			}
			if !matchAnyPeer(cs.PeerCertificates[0], allow) {
				if onReject != nil {
					onReject("allow_peers")
				}
				return ErrPeerNotAllowed
			}
			return nil
		},
	}
	return tc, leaf.NotAfter, nil
}

// TLSReloader holds an atomic *tls.Config snapshot for zero-drop listener certificate rotation.
type TLSReloader struct {
	mu         sync.Mutex
	cur        atomic.Pointer[tls.Config]
	expiryUnix atomic.Int64
	lastErr    atomic.Value
	onReject   func(reason string)
}

// NewTLSReloader initializes a hot-reloadable server TLS configuration.
func NewTLSReloader(cfg ServerTLSConfig, onReject func(reason string)) (*TLSReloader, error) {
	r := &TLSReloader{onReject: onReject}
	if err := r.Reload(cfg); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload validates cfg and atomically activates it; on failure the previous config stays active.
func (r *TLSReloader) Reload(cfg ServerTLSConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	tc, exp, err := buildServerTLSConfig(cfg, r.onReject)
	if err != nil {
		r.lastErr.Store(err.Error())
		return err
	}
	r.cur.Store(tc)
	r.expiryUnix.Store(exp.Unix())
	r.lastErr.Store("")
	return nil
}

// ListenerTLSConfig returns a *tls.Config whose GetConfigForClient reads the latest snapshot.
func (r *TLSReloader) ListenerTLSConfig() *tls.Config {
	return &tls.Config{
		GetConfigForClient: func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			return r.cur.Load(), nil
		},
	}
}

// ExpiryUnix returns the active server leaf certificate NotAfter Unix timestamp.
func (r *TLSReloader) ExpiryUnix() int64 {
	return r.expiryUnix.Load()
}

// BuildClientTLSConfig builds a hardened tls.Config for MLLP senders and proxies.
func BuildClientTLSConfig(cfg ClientTLSConfig, targetHost string) (*tls.Config, error) {
	if cfg.InsecureSkipVerify && !cfg.IUnderstand {
		return nil, ErrInsecureWithoutConsent
	}
	minV, err := parseTLSVersion(cfg.MinVersion, tls.VersionTLS12)
	if err != nil {
		return nil, err
	}
	maxV, err := parseTLSVersion(cfg.MaxVersion, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	if minV > maxV {
		return nil, fmt.Errorf("%w: min_version > max_version", ErrInvalidTLSVersion)
	}
	ciphers, err := resolveCipherSuites(cfg.CipherSuites)
	if err != nil {
		return nil, err
	}

	caPool, _, err := loadCertPool(cfg.CAPEM, cfg.CAFile)
	if err != nil {
		return nil, err
	}

	var certs []tls.Certificate
	if len(cfg.ClientCertPEM) > 0 || cfg.ClientCertFile != "" {
		c, _, err := loadKeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM, cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}

	serverName := cfg.ServerName
	if serverName == "" {
		serverName = targetHost
	}

	pins := make([]string, 0, len(cfg.PinSHA256))
	for _, p := range cfg.PinSHA256 {
		norm := normalizeHexPin(p)
		if len(norm) != 64 {
			return nil, fmt.Errorf("mllp: invalid pin_sha256 %q (must be 64 hex characters)", p)
		}
		if _, derr := hex.DecodeString(norm); derr != nil {
			return nil, fmt.Errorf("mllp: invalid pin_sha256 %q: %w", p, derr)
		}
		pins = append(pins, norm)
	}

	tc := &tls.Config{
		MinVersion:         minV,
		MaxVersion:         maxV,
		CipherSuites:       ciphers,
		RootCAs:            caPool,
		Certificates:       certs,
		ServerName:         serverName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(pins) == 0 {
				return nil
			}
			if len(cs.PeerCertificates) == 0 {
				return ErrPinMismatch
			}
			leaf := cs.PeerCertificates[0]
			if !matchPins(leaf, pins) {
				return ErrPinMismatch
			}
			return nil
		},
	}
	return tc, nil
}

func matchAnyPeer(cert *x509.Certificate, allow []PeerMatcher) bool {
	if cert == nil {
		return false
	}
	leafPin := certSHA256Hex(cert.Raw)
	spkiPin := certSHA256Hex(cert.RawSubjectPublicKeyInfo)
	for _, m := range allow {
		if m.SHA256 != "" {
			want := normalizeHexPin(m.SHA256)
			if want != "" && (want == leafPin || want == spkiPin) {
				return true
			}
		}
		if m.CN != "" && cert.Subject.CommonName == m.CN {
			return true
		}
		if m.SAN != "" {
			for _, dns := range cert.DNSNames {
				if dns == m.SAN {
					return true
				}
			}
			for _, ip := range cert.IPAddresses {
				if ip.String() == m.SAN {
					return true
				}
			}
		}
	}
	return false
}

func matchPins(cert *x509.Certificate, pins []string) bool {
	leafPin := certSHA256Hex(cert.Raw)
	spkiPin := certSHA256Hex(cert.RawSubjectPublicKeyInfo)
	for _, want := range pins {
		if want == leafPin || want == spkiPin {
			return true
		}
	}
	return false
}

func normalizeHexPin(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.ReplaceAll(s, ":", "")
	return s
}

func certSHA256Hex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ExtractPeerInfo formats negotiated TLS connection state into PeerInfo.
func ExtractPeerInfo(conn net.Conn) PeerInfo {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return PeerInfo{}
	}
	cs := tc.ConnectionState()
	ver := "unknown"
	switch cs.Version {
	case tls.VersionTLS12:
		ver = "TLS1.2"
	case tls.VersionTLS13:
		ver = "TLS1.3"
	}
	out := PeerInfo{
		Enabled: true,
		Version: ver,
		Cipher:  tls.CipherSuiteName(cs.CipherSuite),
	}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		out.PeerCN = leaf.Subject.CommonName
		var sans []string
		sans = append(sans, leaf.DNSNames...)
		for _, ip := range leaf.IPAddresses {
			sans = append(sans, ip.String())
		}
		out.PeerSAN = strings.Join(sans, ",")
		out.PeerSHA256 = certSHA256Hex(leaf.Raw)
	}
	return out
}

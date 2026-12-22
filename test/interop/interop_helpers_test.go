//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func requireTCP(t *testing.T, envKey, defaultAddr string) string {
	t.Helper()
	addr := envOrDefault(envKey, defaultAddr)
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		t.Skipf("skipping live interop test (%s=%s unreachable: %v); start stack with: podman compose -f deploy/interop/compose.yml up -d", envKey, addr, err)
	}
	_ = conn.Close()
	return addr
}

func requireHTTP(t *testing.T, envKey, defaultURL, probePath string) string {
	t.Helper()
	base := strings.TrimRight(envOrDefault(envKey, defaultURL), "/")
	cl := &http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Get(base + probePath)
	if err != nil {
		t.Skipf("skipping live interop test (%s=%s unreachable: %v); start stack with: podman compose -f deploy/interop/compose.yml up -d", envKey, base, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		t.Skipf("skipping live interop test (%s=%s returned HTTP %d)", envKey, base, resp.StatusCode)
	}
	return base
}

type memPipeListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemPipeListener(port int) *memPipeListener {
	return &memPipeListener{
		addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port},
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (p *memPipeListener) Accept() (net.Conn, error) {
	select {
	case <-p.closed:
		return nil, net.ErrClosed
	case c := <-p.ch:
		return c, nil
	}
}

func (p *memPipeListener) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *memPipeListener) Addr() net.Addr { return p.addr }

func (p *memPipeListener) dialCtx(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	case <-p.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case p.ch <- c1:
		return c2, nil
	}
}

// listenOrPipe opens a real loopback TCP listener when allowed by the host/sandbox,
// seamlessly falling back to an in-memory net.Pipe listener when sandbox ACLs block loopback sockets.
func listenOrPipe(t *testing.T, fallbackPort int) (net.Listener, func(context.Context, string, string) (net.Conn, error), string) {
	t.Helper()
	if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		addr := ln.Addr().String()
		if conn, dErr := net.DialTimeout("tcp", addr, 500*time.Millisecond); dErr == nil {
			_ = conn.Close()
			if c, aErr := ln.Accept(); aErr == nil {
				_ = c.Close()
			}
			return ln, nil, addr
		}
		_ = ln.Close()
	}
	pl := newMemPipeListener(fallbackPort)
	return pl, pl.dialCtx, pl.Addr().String()
}

type certPair struct {
	CertPEM []byte
	KeyPEM  []byte
}

type testPKI struct {
	CAPEM           []byte
	UntrustedCAPEM  []byte
	ServerValid     certPair
	ServerExpired   certPair
	ServerWrongSAN  certPair
	ClientValid     certPair
	ClientExpired   certPair
	ClientUntrusted certPair
}

func makeTestPKI(t *testing.T) testPKI {
	t.Helper()
	now := time.Now().UTC()
	caKey, caCert, caPEM := genCA(t, "JoyConnect-Interop-CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	badCAKey, badCACert, badCAPEM := genCA(t, "Untrusted-CA", now.Add(-time.Hour), now.Add(24*time.Hour))

	return testPKI{
		CAPEM:           caPEM,
		UntrustedCAPEM:  badCAPEM,
		ServerValid:     genLeaf(t, caCert, caKey, "mllp-server.local", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour), true),
		ServerExpired:   genLeaf(t, caCert, caKey, "mllp-expired.local", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-48*time.Hour), now.Add(-24*time.Hour), true),
		ServerWrongSAN:  genLeaf(t, caCert, caKey, "wrong.example.test", []string{"wrong.example.test"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour), true),
		ClientValid:     genLeaf(t, caCert, caKey, "edge-client-01", []string{"edge-client-01"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour), false),
		ClientExpired:   genLeaf(t, caCert, caKey, "edge-client-exp", []string{"edge-client-exp"}, nil, now.Add(-48*time.Hour), now.Add(-24*time.Hour), false),
		ClientUntrusted: genLeaf(t, badCACert, badCAKey, "rogue-client", []string{"rogue-client"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour), false),
	}
}

func genCA(t *testing.T, cn string, notBefore, notAfter time.Time) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func genLeaf(
	t *testing.T,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	cn string,
	dns []string,
	ips []net.IP,
	notBefore, notAfter time.Time,
	server bool,
) certPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if server {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           eku,
		DNSNames:              dns,
		IPAddresses:           ips,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return certPair{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

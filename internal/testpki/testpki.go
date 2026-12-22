// SPDX-License-Identifier: MPL-2.0

// Package testpki generates ephemeral in-memory X.509 certificate hierarchies
// for TLS, mTLS, SPKI pinning, and certificate rotation tests using stdlib only.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CertPair holds PEM-encoded cert/key bytes plus parsed X.509 / tls.Certificate values.
type CertPair struct {
	CertPEM []byte
	KeyPEM  []byte
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	TLSCert tls.Certificate
}

// PKI provides a complete ephemeral CA and certificate test matrix.
type PKI struct {
	CA             CertPair
	AltCA          CertPair
	Server         CertPair
	ServerRotated  CertPair
	ServerExpired  CertPair
	ServerFuture   CertPair
	ServerWrongSAN CertPair
	Client1        CertPair
	Client2        CertPair
	ClientAltCA    CertPair
}

// Generate creates a fresh CA, alternate CA, and server/client certificate matrix.
func Generate() (*PKI, error) {
	now := time.Now().UTC()
	ca, err := genCA("JoyConnect Test CA", now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	altCA, err := genCA("JoyConnect Rogue CA", now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}

	server, err := genLeaf(ca, "mllp-server", []string{"localhost", "mllp.local"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	rotated, err := genLeaf(ca, "mllp-server-rotated", []string{"localhost", "mllp.local"}, []net.IP{net.ParseIP("127.0.0.1")}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-1*time.Hour), now.Add(48*time.Hour))
	if err != nil {
		return nil, err
	}
	expired, err := genLeaf(ca, "mllp-expired", []string{"localhost"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-48*time.Hour), now.Add(-1*time.Hour))
	if err != nil {
		return nil, err
	}
	future, err := genLeaf(ca, "mllp-future", []string{"localhost"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(24*time.Hour), now.Add(48*time.Hour))
	if err != nil {
		return nil, err
	}
	wrongSAN, err := genLeaf(ca, "wrong.example", []string{"wrong.example"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	c1, err := genLeaf(ca, "client1", []string{"client1.local"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	c2, err := genLeaf(ca, "client2", []string{"client2.local"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}
	cAlt, err := genLeaf(altCA, "client-alt", []string{"client-alt.local"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-1*time.Hour), now.Add(24*time.Hour))
	if err != nil {
		return nil, err
	}

	return &PKI{
		CA:             ca,
		AltCA:          altCA,
		Server:         server,
		ServerRotated:  rotated,
		ServerExpired:  expired,
		ServerFuture:   future,
		ServerWrongSAN: wrongSAN,
		Client1:        c1,
		Client2:        c2,
		ClientAltCA:    cAlt,
	}, nil
}

// SPKIPinSHA256 returns the lowercase hex SHA-256 digest of cert's SubjectPublicKeyInfo.
func SPKIPinSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// LeafPinSHA256 returns the lowercase hex SHA-256 digest of cert's DER bytes.
func LeafPinSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// WriteFiles writes PEM files for pki into dir and returns their paths.
type Files struct {
	CAFile         string
	ServerCertFile string
	ServerKeyFile  string
	ClientCertFile string
	ClientKeyFile  string
}

// WriteFiles writes CA, Server, and Client1 PEM files into dir with 0600 permissions for keys.
func (p *PKI) WriteFiles(dir string) (Files, error) {
	f := Files{
		CAFile:         filepath.Join(dir, "ca.crt"),
		ServerCertFile: filepath.Join(dir, "server.crt"),
		ServerKeyFile:  filepath.Join(dir, "server.key"),
		ClientCertFile: filepath.Join(dir, "client.crt"),
		ClientKeyFile:  filepath.Join(dir, "client.key"),
	}
	if err := os.WriteFile(f.CAFile, p.CA.CertPEM, 0o644); err != nil {
		return f, err
	}
	if err := os.WriteFile(f.ServerCertFile, p.Server.CertPEM, 0o644); err != nil {
		return f, err
	}
	if err := os.WriteFile(f.ServerKeyFile, p.Server.KeyPEM, 0o600); err != nil {
		return f, err
	}
	if err := os.WriteFile(f.ClientCertFile, p.Client1.CertPEM, 0o644); err != nil {
		return f, err
	}
	if err := os.WriteFile(f.ClientKeyFile, p.Client1.KeyPEM, 0o600); err != nil {
		return f, err
	}
	return f, nil
}

func genCA(cn string, notBefore, notAfter time.Time) (CertPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertPair{}, err
	}
	serial, err := randSerial()
	if err != nil {
		return CertPair{}, err
	}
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
		return CertPair{}, err
	}
	return wrapPair(der, key)
}

func genLeaf(ca CertPair, cn string, dns []string, ips []net.IP, eku []x509.ExtKeyUsage, notBefore, notAfter time.Time) (CertPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertPair{}, err
	}
	serial, err := randSerial()
	if err != nil {
		return CertPair{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return CertPair{}, err
	}
	return wrapPair(der, key)
}

func wrapPair(der []byte, key *ecdsa.PrivateKey) (CertPair, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return CertPair{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return CertPair{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return CertPair{}, err
	}
	return CertPair{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		Cert:    cert,
		Key:     key,
		TLSCert: tlsCert,
	}, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 62)
	return rand.Int(rand.Reader, limit)
}

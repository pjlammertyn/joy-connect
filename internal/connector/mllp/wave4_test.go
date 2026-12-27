// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/netip"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

func TestWave4TLSFailClosedAndPinValidation(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}

	// AllowPeers without ClientAuthRequire rejected.
	if _, _, err := buildServerTLSConfig(ServerTLSConfig{
		Enabled:     true,
		CertPEM:     pki.Server.CertPEM,
		KeyPEM:      pki.Server.KeyPEM,
		ClientAuth:  ClientAuthRequest,
		ClientCAPEM: pki.CA.CertPEM,
		AllowPeers:  []PeerMatcher{{CN: "client"}},
	}, nil); err == nil {
		t.Fatal("expected error when AllowPeers set with ClientAuth != require")
	}

	// ClientAuthRequest without CA bundle rejected.
	if _, _, err := buildServerTLSConfig(ServerTLSConfig{
		Enabled:    true,
		CertPEM:    pki.Server.CertPEM,
		KeyPEM:     pki.Server.KeyPEM,
		ClientAuth: ClientAuthRequest,
	}, nil); err == nil {
		t.Fatal("expected error when ClientAuthRequest missing CA bundle")
	}

	// VerifyConnection fails closed on empty PeerCertificates when allow_peers non-empty.
	tc, _, err := buildServerTLSConfig(ServerTLSConfig{
		Enabled:     true,
		CertPEM:     pki.Server.CertPEM,
		KeyPEM:      pki.Server.KeyPEM,
		ClientAuth:  ClientAuthRequire,
		ClientCAPEM: pki.CA.CertPEM,
		AllowPeers:  []PeerMatcher{{CN: "client"}},
	}, nil)
	if err != nil {
		t.Fatalf("buildServerTLSConfig: %v", err)
	}
	if err := tc.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrPeerNotAllowed) {
		t.Fatalf("expected ErrPeerNotAllowed on empty PeerCertificates, got %v", err)
	}

	// Invalid PinSHA256 rejected.
	if _, err := BuildClientTLSConfig(ClientTLSConfig{
		Enabled:   true,
		PinSHA256: []string{"not-a-valid-pin"},
	}, "localhost"); err == nil {
		t.Fatal("expected error on invalid PinSHA256")
	}
}

func TestWave4ListenerDefaultsCIDRFailClosedAndGarbageCap(t *testing.T) {
	l, err := NewListener(ListenerConfig{})
	if err != nil {
		t.Fatalf("NewListener: %v", err)
	}
	if l.cfg.IdleTimeout <= 0 || l.cfg.ReceiveTimeout <= 0 || l.cfg.MaxConnsPerIP <= 0 {
		t.Fatalf("expected non-zero safe defaults, got %+v", l.cfg)
	}
	l.cidrs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if l.cidrAllowed(nil) {
		t.Fatal("expected cidrAllowed(nil) to fail closed when cidrs configured")
	}

	// Garbage cap returns ErrProtocol.
	garbage := bytes.Repeat([]byte("X"), DefaultMaxGarbageBytes+10)
	fr := NewFrameReader(bytes.NewReader(garbage), ReaderOptions{})
	if _, err := fr.Next(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected ErrProtocol after exceeding garbage cap, got %v", err)
	}
}

// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

func TestEngineMLLPTLSAndMutualTLSAndPlaintextFallback(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatalf("testpki.Generate: %v", err)
	}
	secrets := map[string]string{
		"ca":          string(pki.CA.CertPEM),
		"server_cert": string(pki.Server.CertPEM),
		"server_key":  string(pki.Server.KeyPEM),
		"client_cert": string(pki.Client1.CertPEM),
		"client_key":  string(pki.Client1.KeyPEM),
		"client2_crt": string(pki.Client2.CertPEM),
		"client2_key": string(pki.Client2.KeyPEM),
	}
	resolver := func(_ context.Context, name string) (string, error) {
		v, ok := secrets[name]
		if !ok {
			return "", fmt.Errorf("missing secret %q", name)
		}
		return v, nil
	}

	sample := []byte("MSH|^~\\&|APP|FAC|RAPP|RFAC|20250401120000||ADT^A01^ADT_A01|MSG_TLS|P|2.5.1\rPID|1||MRN1||Doe^Jane\r")
	enabled := true

	t.Run("server TLS with secret refs", func(t *testing.T) {
		ctx, fs, ls, _ := setupEngineEnv(t)
		inLN := newPipeLN(3575)
		defer inLN.Close()
		downLN := newPipeLN(13575)
		defer downLN.Close()

		var mu sync.Mutex
		var gotPeerCN, gotTLS string
		downSrv, err := mllp.NewListener(mllp.ListenerConfig{
			FlowID:        "down",
			ConnectorName: "down",
			TLS: mllp.ServerTLSConfig{
				Enabled:    true,
				CertPEM:    pki.Server.CertPEM,
				KeyPEM:     pki.Server.KeyPEM,
				MinVersion: "1.2",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		downCtx, downCancel := context.WithCancel(context.Background())
		defer downCancel()
		go func() {
			_ = downSrv.Serve(downCtx, downLN, dispFn(func(_ context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
				mu.Lock()
				gotTLS = msg.SourceMap["tls"]
				gotPeerCN = msg.SourceMap["tls_peer_cn"]
				mu.Unlock()
				return mllp.DispatchResult{Accepted: true}, nil
			}))
		}()

		mgr, err := NewManager(Options{
			Flows:          fs,
			Live:           ls,
			SecretResolver: resolver,
			DrainTimeout:   100 * time.Millisecond,
			Listen: func(_, addr string) (net.Listener, error) {
				if strings.Contains(addr, ":3575") {
					return inLN, nil
				}
				return nil, fmt.Errorf("unexpected listen %s", addr)
			},
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				if strings.Contains(addr, "13575") {
					return downLN.dial()
				}
				return nil, fmt.Errorf("unexpected dial %s", addr)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Shutdown(context.Background())

		fl, err := fs.Create(ctx, flows.CreateInput{
			Name: "mllp_tls_flow", Enabled: true,
			Definition: flows.Definition{
				Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
				Nodes: []flows.Node{
					{
						ID: "in_tls", Kind: flows.NodeInput, Type: "mllp", InboundType: "hl7v2",
						Properties: mustJSON(map[string]any{
							"listen_address": "127.0.0.1", "port": 3575,
							"tls": map[string]any{
								"enabled":     true,
								"cert_ref":    "${secret:server_cert}",
								"key_ref":     "${secret:server_key}",
								"min_version": "1.2",
								"client_auth": "none",
							},
						}),
					},
					{
						ID: "out_tls", Kind: flows.NodeOutput, Type: "mllp", OutboundType: "hl7v2",
						Properties: mustJSON(map[string]any{
							"host": "127.0.0.1", "port": 13575,
							"tls": map[string]any{
								"enabled":      true,
								"ca_ref":       "${secret:ca}",
								"server_name":  "localhost",
								"min_version":  "1.2",
								"mtls_enabled": false,
							},
						}),
					},
				},
				Edges: []flows.Edge{{From: "in_tls", To: "out_tls", Enabled: &enabled}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
			t.Fatalf("StartFlow failed: %v", err)
		}

		snd, err := mllp.NewSender(mllp.SenderConfig{
			Address: "127.0.0.1:3575",
			TLS: mllp.ClientTLSConfig{
				Enabled:    true,
				CAPEM:      pki.CA.CertPEM,
				ServerName: "localhost",
			},
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return inLN.dial() },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer snd.Close()

		res, err := snd.Send(ctx, mllp.OutboundMessage{Payload: sample})
		if err != nil || res.AckCode != "AA" {
			t.Fatalf("TLS Send = (%+v, %v), want AA", res, err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			ok := gotTLS == "true"
			mu.Unlock()
			if ok {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		if gotTLS != "true" || gotPeerCN != "" {
			t.Fatalf("downstream TLS metadata got tls=%q peerCN=%q, want true / empty", gotTLS, gotPeerCN)
		}
	})

	t.Run("mutual TLS with allow_peers enforcement", func(t *testing.T) {
		ctx, fs, ls, _ := setupEngineEnv(t)
		inLN := newPipeLN(4575)
		defer inLN.Close()
		downLN := newPipeLN(14575)
		defer downLN.Close()

		var mu sync.Mutex
		var gotPeerCN string
		downSrv, err := mllp.NewListener(mllp.ListenerConfig{
			FlowID:        "down-mtls",
			ConnectorName: "down-mtls",
			TLS: mllp.ServerTLSConfig{
				Enabled:     true,
				CertPEM:     pki.Server.CertPEM,
				KeyPEM:      pki.Server.KeyPEM,
				ClientAuth:  mllp.ClientAuthRequire,
				ClientCAPEM: pki.CA.CertPEM,
				AllowPeers:  []mllp.PeerMatcher{{CN: "client1"}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		downCtx, downCancel := context.WithCancel(context.Background())
		defer downCancel()
		go func() {
			_ = downSrv.Serve(downCtx, downLN, dispFn(func(_ context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
				mu.Lock()
				gotPeerCN = msg.SourceMap["tls_peer_cn"]
				mu.Unlock()
				return mllp.DispatchResult{Accepted: true}, nil
			}))
		}()

		mgr, err := NewManager(Options{
			Flows:          fs,
			Live:           ls,
			SecretResolver: resolver,
			DrainTimeout:   100 * time.Millisecond,
			Listen: func(_, addr string) (net.Listener, error) {
				if strings.Contains(addr, ":4575") {
					return inLN, nil
				}
				return nil, fmt.Errorf("unexpected listen %s", addr)
			},
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				if strings.Contains(addr, "14575") {
					return downLN.dial()
				}
				return nil, fmt.Errorf("unexpected dial %s", addr)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Shutdown(context.Background())

		fl, err := fs.Create(ctx, flows.CreateInput{
			Name: "mllp_mtls_flow", Enabled: true,
			Definition: flows.Definition{
				Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
				Nodes: []flows.Node{
					{
						ID: "in_mtls", Kind: flows.NodeInput, Type: "mllp", InboundType: "hl7v2",
						Properties: mustJSON(map[string]any{
							"listen_address": "127.0.0.1", "port": 4575,
							"tls": map[string]any{
								"enabled":       true,
								"cert_ref":      "${secret:server_cert}",
								"key_ref":       "${secret:server_key}",
								"client_auth":   "require",
								"client_ca_ref": "${secret:ca}",
								"allow_peers":   "cn=client1",
							},
						}),
					},
					{
						ID: "out_mtls", Kind: flows.NodeOutput, Type: "mllp", OutboundType: "hl7v2",
						Properties: mustJSON(map[string]any{
							"host": "127.0.0.1", "port": 14575,
							"tls": map[string]any{
								"enabled":         true,
								"ca_ref":          "${secret:ca}",
								"server_name":     "localhost",
								"mtls_enabled":    true,
								"client_cert_ref": "${secret:client_cert}",
								"client_key_ref":  "${secret:client_key}",
							},
						}),
					},
				},
				Edges: []flows.Edge{{From: "in_mtls", To: "out_mtls", Enabled: &enabled}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
			t.Fatalf("StartFlow mTLS failed: %v", err)
		}

		// Allowed client1 succeeds.
		okSnd, err := mllp.NewSender(mllp.SenderConfig{
			Address: "127.0.0.1:4575",
			TLS: mllp.ClientTLSConfig{
				Enabled:       true,
				CAPEM:         pki.CA.CertPEM,
				ServerName:    "localhost",
				ClientCertPEM: pki.Client1.CertPEM,
				ClientKeyPEM:  pki.Client1.KeyPEM,
			},
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return inLN.dial() },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer okSnd.Close()
		if res, err := okSnd.Send(ctx, mllp.OutboundMessage{Payload: sample}); err != nil || res.AckCode != "AA" {
			t.Fatalf("mTLS client1 Send = (%+v, %v), want AA", res, err)
		}

		// Client without cert is rejected.
		noCertSnd, err := mllp.NewSender(mllp.SenderConfig{
			Address: "127.0.0.1:4575",
			TLS: mllp.ClientTLSConfig{
				Enabled:    true,
				CAPEM:      pki.CA.CertPEM,
				ServerName: "localhost",
			},
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return inLN.dial() },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer noCertSnd.Close()
		if _, err := noCertSnd.Send(ctx, mllp.OutboundMessage{Payload: sample}); err == nil {
			t.Fatal("expected mTLS listener to reject client without certificate")
		}

		// Client2 (wrong CN) is rejected by allow_peers.
		wrongCNSnd, err := mllp.NewSender(mllp.SenderConfig{
			Address: "127.0.0.1:4575",
			TLS: mllp.ClientTLSConfig{
				Enabled:       true,
				CAPEM:         pki.CA.CertPEM,
				ServerName:    "localhost",
				ClientCertPEM: pki.Client2.CertPEM,
				ClientKeyPEM:  pki.Client2.KeyPEM,
			},
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return inLN.dial() },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer wrongCNSnd.Close()
		if _, err := wrongCNSnd.Send(ctx, mllp.OutboundMessage{Payload: sample}); err == nil {
			t.Fatal("expected mTLS listener to reject client2 not in allow_peers")
		}

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			ok := gotPeerCN == "client1"
			mu.Unlock()
			if ok {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		if gotPeerCN != "client1" {
			t.Fatalf("downstream mTLS peerCN = %q, want client1", gotPeerCN)
		}
	})

	t.Run("explicit tls.enabled=false works in plaintext", func(t *testing.T) {
		ctx, fs, ls, _ := setupEngineEnv(t)
		inLN := newPipeLN(5575)
		defer inLN.Close()

		mgr, err := NewManager(Options{
			Flows:        fs,
			Live:         ls,
			DrainTimeout: 100 * time.Millisecond,
			Listen: func(_, addr string) (net.Listener, error) {
				if strings.Contains(addr, ":5575") {
					return inLN, nil
				}
				return nil, fmt.Errorf("unexpected listen %s", addr)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Shutdown(context.Background())

		fl, err := fs.Create(ctx, flows.CreateInput{
			Name: "mllp_plain_flow", Enabled: true,
			Definition: flows.Definition{
				Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
				Nodes: []flows.Node{
					{
						ID: "in_plain", Kind: flows.NodeInput, Type: "mllp", InboundType: "hl7v2",
						Properties: mustJSON(map[string]any{
							"listen_address": "127.0.0.1", "port": 5575,
							"tls": map[string]any{"enabled": false},
						}),
					},
					{ID: "out_mem", Kind: flows.NodeOutput, Type: "memory"},
				},
				Edges: []flows.Edge{{From: "in_plain", To: "out_mem", Enabled: &enabled}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
			t.Fatalf("StartFlow plaintext failed: %v", err)
		}

		snd, err := mllp.NewSender(mllp.SenderConfig{
			Address:     "127.0.0.1:5575",
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return inLN.dial() },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer snd.Close()

		res, err := snd.Send(ctx, mllp.OutboundMessage{Payload: sample})
		if err != nil || res.AckCode != "AA" {
			t.Fatalf("plaintext Send = (%+v, %v), want AA", res, err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			msgs, _ := ls.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID})
			if len(msgs) == 1 {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("expected plaintext message recorded in livestore")
	})
}

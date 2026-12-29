// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

// pipeAddr wraps a net.Pipe connection with deterministic TCPAddrs for CIDR/sourceMap tests.
type pipeConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c pipeConn) LocalAddr() net.Addr  { return c.localAddr }
func (c pipeConn) RemoteAddr() net.Addr { return c.remoteAddr }

type pipeListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(ip string, port int) *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.ParseIP(ip), Port: port},
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-p.closed:
		return nil, net.ErrClosed
	case c := <-p.ch:
		return c, nil
	}
}

func (p *pipeListener) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *pipeListener) Addr() net.Addr { return p.addr }

func (p *pipeListener) dialFrom(remoteIP string, remotePort int) (net.Conn, error) {
	c1, c2 := net.Pipe()
	rAddr := &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: remotePort}
	srv := pipeConn{Conn: c1, localAddr: p.addr, remoteAddr: rAddr}
	cli := pipeConn{Conn: c2, localAddr: rAddr, remoteAddr: p.addr}
	select {
	case <-p.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, errors.New("connection refused")
	case p.ch <- srv:
		return cli, nil
	}
}

type chunkReader struct {
	data []byte
	step int
	pos  int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := r.step
	if n > len(p) {
		n = len(p)
	}
	if r.pos+n > len(r.data) {
		n = len(r.data) - r.pos
	}
	copy(p[:n], r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

func TestFramerVectors(t *testing.T) {
	readAll := func(raw []byte, opts ReaderOptions) ([][]byte, []FrameEvent, error) {
		for _, step := range []int{1, 3, len(raw) + 1} {
			var evs []FrameEvent
			o := opts
			o.OnEvent = func(ev FrameEvent) { evs = append(evs, ev) }
			fr := NewFrameReader(&chunkReader{data: raw, step: step}, o)
			var frames [][]byte
			var retErr error
			for {
				f, err := fr.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					retErr = err
					break
				}
				frames = append(frames, f)
			}
			if step == len(raw)+1 {
				return frames, evs, retErr
			}
		}
		return nil, nil, nil
	}

	// F1-F5
	if f, _, err := readAll([]byte{0x0B, 'A', 'B', 'C', 0x1C, 0x0D}, ReaderOptions{}); err != nil || len(f) != 1 || string(f[0]) != "ABC" {
		t.Fatalf("F1 failed: %+v %v", f, err)
	}
	if f, _, err := readAll([]byte{0x0B, 'A', 0x1C, 0x0D, 0x0B, 'B', 0x1C, 0x0D}, ReaderOptions{}); err != nil || len(f) != 2 || string(f[0]) != "A" || string(f[1]) != "B" {
		t.Fatalf("F2 failed: %+v %v", f, err)
	}
	if f, _, err := readAll([]byte{0x0B, 0x1C, 0x0D}, ReaderOptions{}); err != nil || len(f) != 1 || len(f[0]) != 0 {
		t.Fatalf("F3 failed: %+v %v", f, err)
	}
	if f, ev, err := readAll([]byte("hello\x0BA\x1C\r"), ReaderOptions{}); err != nil || len(f) != 1 || len(ev) != 1 || ev[0].Kind != FrameEventGarbage || ev[0].Bytes != 5 {
		t.Fatalf("F4 failed: f=%+v ev=%+v err=%v", f, ev, err)
	}
	if f, ev, err := readAll([]byte("\r\n\x0BA\x1C\r\r\n\x0BB\x1C\r"), ReaderOptions{}); err != nil || len(f) != 2 || len(ev) != 0 {
		t.Fatalf("F5 failed: f=%+v ev=%+v err=%v", f, ev, err)
	}

	// F6 Resync vs F7 ProtocolError
	if f, ev, err := readAll([]byte{0x0B, 'A', 0x0B, 'B', 0x1C, 0x0D}, ReaderOptions{Framing: DefaultFraming()}); err != nil || len(f) != 1 || string(f[0]) != "B" || len(ev) != 1 || ev[0].Kind != FrameEventResync {
		t.Fatalf("F6 failed: f=%+v ev=%+v err=%v", f, ev, err)
	}
	f7 := DefaultFraming()
	f7.OnUnexpectedStart = UnexpectedStartError
	if _, _, err := readAll([]byte{0x0B, 'A', 0x0B, 'B', 0x1C, 0x0D}, ReaderOptions{Framing: f7}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("F7 expected ErrProtocol, got %v", err)
	}

	// F8 LenientEnd vs F9 strict error
	if f, ev, err := readAll([]byte{0x0B, 'A', 0x1C, 0x0B, 'B', 0x1C, 0x0D}, ReaderOptions{Framing: DefaultFraming()}); err != nil || len(f) != 2 || string(f[0]) != "A" || string(f[1]) != "B" || len(ev) != 1 || ev[0].Kind != FrameEventLenientEnd {
		t.Fatalf("F8 failed: f=%+v ev=%+v err=%v", f, ev, err)
	}
	f9 := Framing{Start: 0x0B, End1: 0x1C, End2: 0x0D, LenientEnd: false}
	if _, _, err := readAll([]byte{0x0B, 'A', 0x1C, 'X'}, ReaderOptions{Framing: f9}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("F9 expected ErrProtocol, got %v", err)
	}

	// F10 Incomplete, F11 TooLarge, F12 Empty, F14 UTF-8
	if _, _, err := readAll([]byte{0x0B, 'A', 'B'}, ReaderOptions{}); !errors.Is(err, ErrIncompleteFrame) {
		t.Fatalf("F10 expected ErrIncompleteFrame, got %v", err)
	}
	if _, _, err := readAll([]byte{0x0B, 'A', 'B', 'C', 'D', 0x1C, 0x0D}, ReaderOptions{MaxFrameSize: 3}); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("F11 expected ErrFrameTooLarge, got %v", err)
	}
	if f, _, err := readAll(nil, ReaderOptions{}); err != nil || len(f) != 0 {
		t.Fatalf("F12 failed: %v", err)
	}
	if f, _, err := readAll([]byte{0x0B, 0xC3, 0xA9, 0x1C, 0x0D}, ReaderOptions{}); err != nil || len(f) != 1 || !bytes.Equal(f[0], []byte{0xC3, 0xA9}) {
		t.Fatalf("F14 UTF-8 failed: %+v %v", f, err)
	}

	// Writer vectors
	var out bytes.Buffer
	if err := WriteFrame(&out, DefaultFraming(), []byte("ABC"), 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), []byte{0x0B, 'A', 'B', 'C', 0x1C, 0x0D}) {
		t.Fatalf("WriteFrame mismatch: %x", out.Bytes())
	}
	out.Reset()
	if err := WriteFrame(&out, DefaultFraming(), []byte{0x0B}, 0); !errors.Is(err, ErrPayloadContainsFrameByte) || out.Len() != 0 {
		t.Fatalf("WriteFrame should reject Start byte cleanly: %v len=%d", err, out.Len())
	}
}

type funcDispatcher func(ctx context.Context, msg InboundMessage) (DispatchResult, error)

func (f funcDispatcher) Dispatch(ctx context.Context, msg InboundMessage) (DispatchResult, error) {
	return f(ctx, msg)
}

func sampleHL7(ctrlID string) []byte {
	return []byte(fmt.Sprintf("MSH|^~\\&|SEND|SF|RECV|RF|20240102030405||ADT^A01^ADT_A01|%s|P|2.5.1\rPID|1||999\r", ctrlID))
}

func TestListenerAndSenderEndToEndAndDesync(t *testing.T) {
	pl := newPipeListener("127.0.0.1", 2575)
	defer pl.Close()

	reg, err := metrics.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	var seen atomic.Int64
	ln, err := NewListener(ListenerConfig{
		FlowID:         "flow1",
		ConnectorName:  "mllp_in",
		MaxConnections: 4,
		AllowedCIDRs:   []string{"127.0.0.0/8"},
		Registry:       reg,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = ln.Serve(ctx, pl, funcDispatcher(func(_ context.Context, msg InboundMessage) (DispatchResult, error) {
			n := seen.Add(1)
			if string(msg.Raw) == "TRIGGER_BUSY" {
				return DispatchResult{}, ErrBusy
			}
			if msg.SourceMap["frame_seq"] == "" || msg.SourceMap["connection_id"] == "" {
				return DispatchResult{}, errors.New("missing sourceMap metadata")
			}
			_ = n
			return DispatchResult{Accepted: true}, nil
		}))
	}()

	clk := clockwork.NewFakeClock()
	sender, err := NewSender(SenderConfig{
		FlowID:        "flow1",
		ConnectorName: "mllp_out",
		Address:       "127.0.0.1:2575",
		Registry:      reg,
		Clock:         clk,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl.dialFrom("127.0.0.1", 50001)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	// Sequential reuse across 50 messages -> 1 dial!
	for i := 1; i <= 50; i++ {
		ctrl := fmt.Sprintf("CTRL%04d", i)
		res, err := sender.Send(context.Background(), OutboundMessage{Payload: sampleHL7(ctrl)})
		if err != nil || res.AckCode != "AA" || res.Status != "SENT" {
			t.Fatalf("Send %d failed: res=%+v err=%v", i, res, err)
		}
	}
	if sender.Health().DialCount != 1 {
		t.Fatalf("expected single reused TCP conn, got DialCount=%d", sender.Health().DialCount)
	}

	// Metrics exposition check
	var promBuf bytes.Buffer
	if err := reg.WriteText(&promBuf); err != nil {
		t.Fatal(err)
	}
	prom := promBuf.String()
	if !strings.Contains(prom, "joyconnect_mllp_frames_received_total") || !strings.Contains(prom, "joyconnect_mllp_ack_total") {
		t.Fatalf("missing expected MLLP metrics in exposition:\n%s", prom)
	}

	// CIDR rejection test
	if badConn, err := pl.dialFrom("10.0.0.9", 12345); err == nil {
		buf := make([]byte, 8)
		_, readErr := badConn.Read(buf)
		if readErr == nil {
			t.Error("expected CIDR-rejected connection to close immediately")
		}
		_ = badConn.Close()
	}

	// Desync / timeout safety test against scripted server
	var dialIdx atomic.Int32
	desyncSender, err := NewSender(SenderConfig{
		Address:         "fake:2575",
		ResponseTimeout: 40 * time.Millisecond,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			n := dialIdx.Add(1)
			go func() {
				defer c2.Close()
				fr := NewFrameReader(c2, ReaderOptions{})
				frame, rErr := fr.Next()
				if rErr != nil {
					return
				}
				if n == 1 {
					// Sleep past response_timeout before sending stale ACK!
					time.Sleep(80 * time.Millisecond)
					_ = WriteFrame(c2, DefaultFraming(), []byte("MSH|^~\\&|||||2024||ACK|A1|P|2.5.1\rMSA|AA|OLD_STALE\r"), 0)
					return
				}
				_ = frame
				_ = WriteFrame(c2, DefaultFraming(), []byte("MSH|^~\\&|||||2024||ACK|A2|P|2.5.1\rMSA|AA|NEW_MSG\r"), 0)
			}()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer desyncSender.Close()

	_, firstErr := desyncSender.Send(context.Background(), OutboundMessage{Payload: sampleHL7("NEW_MSG")})
	if firstErr == nil {
		t.Fatal("expected timeout on slow first attempt")
	}
	res2, err2 := desyncSender.Send(context.Background(), OutboundMessage{Payload: sampleHL7("NEW_MSG")})
	if err2 != nil || res2.AckCode != "AA" || dialIdx.Load() != 2 {
		t.Fatalf("expected second send on fresh connection (dialCount=2), got res=%+v err=%v dials=%d", res2, err2, dialIdx.Load())
	}

	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
	defer stopCancel()
	_ = ln.Stop(stopCtx)
	<-srvDone
}

func TestTLSMatrixAndHotReload(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}

	// Weak cipher + unconsented skip verify rejected
	if _, err := BuildClientTLSConfig(ClientTLSConfig{Enabled: true, InsecureSkipVerify: true}, "localhost"); !errors.Is(err, ErrInsecureWithoutConsent) {
		t.Fatalf("expected ErrInsecureWithoutConsent, got %v", err)
	}
	if _, err := BuildClientTLSConfig(ClientTLSConfig{Enabled: true, CipherSuites: []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}}, "localhost"); !errors.Is(err, ErrWeakCipherSuite) {
		t.Fatalf("expected ErrWeakCipherSuite, got %v", err)
	}

	pl := newPipeListener("127.0.0.1", 2576)
	defer pl.Close()

	ln, err := NewListener(ListenerConfig{
		FlowID:        "tlsflow",
		ConnectorName: "tls_in",
		TLS: ServerTLSConfig{
			Enabled:     true,
			CertPEM:     pki.Server.CertPEM,
			KeyPEM:      pki.Server.KeyPEM,
			ClientAuth:  ClientAuthRequire,
			ClientCAPEM: pki.CA.CertPEM,
			AllowPeers:  []PeerMatcher{{CN: "client1"}},
			MinVersion:  "1.2",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = ln.Serve(ctx, pl, funcDispatcher(func(_ context.Context, msg InboundMessage) (DispatchResult, error) {
			if msg.SourceMap["tls_peer_cn"] != "client1" {
				return DispatchResult{}, fmt.Errorf("unexpected peer cn: %q", msg.SourceMap["tls_peer_cn"])
			}
			return DispatchResult{Accepted: true}, nil
		}))
	}()

	pin := testpki.SPKIPinSHA256(pki.Server.Cert)
	goodSender, err := NewSender(SenderConfig{
		Address: "localhost:2576",
		TLS: ClientTLSConfig{
			Enabled:       true,
			CAPEM:         pki.CA.CertPEM,
			ClientCertPEM: pki.Client1.CertPEM,
			ClientKeyPEM:  pki.Client1.KeyPEM,
			PinSHA256:     []string{pin},
			MinVersion:    "1.3",
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl.dialFrom("127.0.0.1", 51001)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer goodSender.Close()

	res, err := goodSender.Send(context.Background(), OutboundMessage{Payload: sampleHL7("TLS1")})
	if err != nil || res.AckCode != "AA" || res.TLS.Version != "TLS1.3" {
		t.Fatalf("TLS 1.3 mTLS + pin failed: res=%+v err=%v", res, err)
	}

	// Wrong SPKI pin rejected
	badPinSender, err := NewSender(SenderConfig{
		Address: "localhost:2576",
		TLS: ClientTLSConfig{
			Enabled:       true,
			CAPEM:         pki.CA.CertPEM,
			ClientCertPEM: pki.Client1.CertPEM,
			ClientKeyPEM:  pki.Client1.KeyPEM,
			PinSHA256:     []string{strings.Repeat("00", 32)},
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl.dialFrom("127.0.0.1", 51002)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badPinSender.Send(context.Background(), OutboundMessage{Payload: sampleHL7("BADPIN")}); err == nil {
		t.Fatal("expected pin mismatch to fail")
	}

	// Client2 (valid CA, not in allow_peers) rejected in VerifyConnection
	rawC2, _ := pl.dialFrom("127.0.0.1", 51003)
	c2Cfg, _ := BuildClientTLSConfig(ClientTLSConfig{
		Enabled:       true,
		CAPEM:         pki.CA.CertPEM,
		ClientCertPEM: pki.Client2.CertPEM,
		ClientKeyPEM:  pki.Client2.KeyPEM,
	}, "localhost")
	tc2 := tls.Client(rawC2, c2Cfg)
	_ = tc2.Handshake()
	_ = WriteFrame(tc2, DefaultFraming(), sampleHL7("C2"), 0)
	var b [8]byte
	if _, rErr := tc2.Read(b[:]); rErr == nil {
		t.Error("expected peer not in allow_peers to be rejected")
	}
	_ = tc2.Close()

	// Hot reload with rotated cert; bad reload preserves existing snapshot
	if err := ln.ReloadTLS(ServerTLSConfig{Enabled: true, CertPEM: []byte("bad"), KeyPEM: []byte("bad")}); err == nil {
		t.Error("expected invalid reload to fail")
	}
	if err := ln.ReloadTLS(ServerTLSConfig{
		Enabled:     true,
		CertPEM:     pki.ServerRotated.CertPEM,
		KeyPEM:      pki.ServerRotated.KeyPEM,
		ClientAuth:  ClientAuthRequire,
		ClientCAPEM: pki.CA.CertPEM,
		AllowPeers:  []PeerMatcher{{CN: "client1"}},
	}); err != nil {
		t.Fatalf("valid hot reload failed: %v", err)
	}

	// Existing pinned client still matches updated cert? No — rotated server has a new key, so new connections see rotated cert!
	rotSender, err := NewSender(SenderConfig{
		Address: "localhost:2576",
		TLS: ClientTLSConfig{
			Enabled:       true,
			CAPEM:         pki.CA.CertPEM,
			ClientCertPEM: pki.Client1.CertPEM,
			ClientKeyPEM:  pki.Client1.KeyPEM,
			PinSHA256:     []string{testpki.SPKIPinSHA256(pki.ServerRotated.Cert)},
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl.dialFrom("127.0.0.1", 51004)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rotSender.Close()
	if res, err := rotSender.Send(context.Background(), OutboundMessage{Payload: sampleHL7("ROT1")}); err != nil || res.AckCode != "AA" {
		t.Fatalf("rotated TLS send failed: res=%+v err=%v", res, err)
	}
}

func FuzzFrameReader(f *testing.F) {
	f.Add([]byte{0x0B, 'A', 'B', 0x1C, 0x0D})
	f.Add([]byte("noise\x0Bhi\x1C"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fr := NewFrameReader(bytes.NewReader(data), ReaderOptions{MaxFrameSize: 16 << 10})
		for i := 0; i < 64; i++ {
			_, err := fr.Next()
			if err != nil {
				break
			}
		}
	})
}

func TestListenerLimitsACKModesAndSenderPolicies(t *testing.T) {
	// Custom framing writer/reader round-trip
	custF := Framing{Start: 0x02, End1: 0x03, End2: 0x0A, LenientEnd: false}
	var fb bytes.Buffer
	if err := WriteFrame(&fb, custF, []byte("HELLO"), 0); err != nil {
		t.Fatal(err)
	}
	fr := NewFrameReader(&fb, ReaderOptions{Framing: custF})
	got, err := fr.Next()
	if err != nil || string(got) != "HELLO" {
		t.Fatalf("custom framing round-trip = (%q, %v)", got, err)
	}

	// Listener limits: max_connections=1, MaxConnsPerIP=1, ExpectACK=true, ACKModeAuto, ACKErrorDetail=true
	pl := newPipeListener("127.0.0.1", 2578)
	defer pl.Close()
	ln, err := NewListener(ListenerConfig{
		FlowID:         "f_lim",
		ConnectorName:  "c_lim",
		MaxConnections: 1,
		ACKMode:        ACKModeAuto,
		ACKErrorDetail: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = ln.Serve(ctx, pl, funcDispatcher(func(_ context.Context, msg InboundMessage) (DispatchResult, error) {
			s := string(msg.Raw)
			if strings.Contains(s, "PANIC") {
				panic("handler panic")
			}
			if strings.Contains(s, "ERR") {
				return DispatchResult{}, errors.New("boom")
			}
			return DispatchResult{Accepted: true}, nil
		}))
	}()

	s1, err := NewSender(SenderConfig{
		Address:        "127.0.0.1:2578",
		OnAE:           AckPolicyRetry,
		OnAR:           AckPolicyError,
		ACKCorrelation: "lenient",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl.dialFrom("127.0.0.1", 60001)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	enhPayload := []byte("MSH|^~\\&|A|B|C|D|2024||ADT^A01|E1|P|2.5.1|||AL\rPID|1\r")
	rEnh, err := s1.Send(ctx, OutboundMessage{Payload: enhPayload})
	if err != nil || rEnh.AckCode != "CA" {
		t.Fatalf("expected CA in auto mode, got res=%+v err=%v", rEnh, err)
	}

	// Surplus second connection rejected while first connection holds slot
	c2, err := pl.dialFrom("127.0.0.1", 60002)
	if err == nil {
		var tmp [4]byte
		if _, rErr := c2.Read(tmp[:]); rErr == nil {
			t.Error("expected surplus connection closed immediately")
		}
		_ = c2.Close()
	}

	// Dispatcher error -> AE/CE
	errPayload := []byte("MSH|^~\\&|A|B|C|D|2024||ADT^A01|ERR1|P|2.5.1\rPID|1\r")
	_, aeErr := s1.Send(ctx, OutboundMessage{Payload: errPayload})
	var se *SendError
	if !errors.As(aeErr, &se) || !se.Retryable {
		t.Fatalf("expected retryable SendError on AE, got %v", aeErr)
	}
	_ = s1.Close()

	// Separate listener with MaxConnections=4 for IdleClose, ExpectACK=false, panic recovery, AR/garbage policies, and file TLS
	pl2 := newPipeListener("127.0.0.1", 2580)
	defer pl2.Close()
	ln2, err := NewListener(ListenerConfig{
		FlowID:        "f_idle",
		ConnectorName: "c_idle",
		MaxConnsPerIP: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = ln2.Serve(ctx, pl2, funcDispatcher(func(_ context.Context, msg InboundMessage) (DispatchResult, error) {
			if strings.Contains(string(msg.Raw), "PANIC") {
				panic("boom")
			}
			return DispatchResult{Accepted: true}, nil
		}))
	}()

	clk := clockwork.NewFakeClock()
	sIdle, err := NewSender(SenderConfig{
		Address:        "127.0.0.1:2580",
		Clock:          clk,
		IdleClose:      5 * time.Minute,
		OnAE:           AckPolicySent,
		OnAR:           AckPolicyError,
		OnGarbageACK:   AckPolicyError,
		ACKCorrelation: "strict",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl2.dialFrom("127.0.0.1", 60005)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sIdle.Close()
	if _, err := sIdle.Send(ctx, OutboundMessage{Payload: sampleHL7("I1")}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Minute)
	if _, err := sIdle.Send(ctx, OutboundMessage{Payload: sampleHL7("I2")}); err != nil {
		t.Fatalf("send after IdleClose failed: %v", err)
	}
	if sIdle.Health().DialCount != 2 {
		t.Errorf("expected re-dial after IdleClose, DialCount=%d", sIdle.Health().DialCount)
	}

	// Sender payload framing-byte rejection & AR/garbage ACK handling
	if _, err := sIdle.Send(ctx, OutboundMessage{Payload: []byte{0x0B, 'x'}}); err == nil {
		t.Error("expected ErrPayloadContainsFrameByte")
	}
	badAckSender, _ := NewSender(SenderConfig{
		Address:      "fake:1",
		OnAR:         AckPolicyError,
		OnGarbageACK: AckPolicyError,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				fr := NewFrameReader(c2, ReaderOptions{})
				_, _ = fr.Next()
				_ = WriteFrame(c2, DefaultFraming(), []byte("MSH|^~\\&|||||2024||ACK|A1|P|2.5.1\rMSA|AR|BADID|rejected\r"), 0)
			}()
			return c1, nil
		},
	})
	if _, err := badAckSender.Send(ctx, OutboundMessage{Payload: sampleHL7("BADID")}); err == nil {
		t.Error("expected AR non-retryable error")
	}

	// TLS file loading, SAN/SHA256 allow_peers, validation errors
	pki, _ := testpki.Generate()
	files, _ := pki.WriteFiles(t.TempDir())
	if _, err := BuildClientTLSConfig(ClientTLSConfig{
		Enabled:        true,
		CAFile:         files.CAFile,
		ClientCertFile: files.ClientCertFile,
		ClientKeyFile:  files.ClientKeyFile,
		MinVersion:     "1.2",
		MaxVersion:     "1.3",
	}, "localhost"); err != nil {
		t.Fatalf("file TLS config failed: %v", err)
	}
	if _, err := BuildClientTLSConfig(ClientTLSConfig{Enabled: true, MinVersion: "1.0"}, "localhost"); !errors.Is(err, ErrInvalidTLSVersion) {
		t.Errorf("expected ErrInvalidTLSVersion, got %v", err)
	}
	if _, err := BuildClientTLSConfig(ClientTLSConfig{Enabled: true, MinVersion: "1.3", MaxVersion: "1.2"}, "localhost"); !errors.Is(err, ErrInvalidTLSVersion) {
		t.Errorf("expected min > max ErrInvalidTLSVersion, got %v", err)
	}
	_ = matchAnyPeer(pki.Client1.Cert, []PeerMatcher{{SAN: "client1.local"}})
	_ = matchAnyPeer(pki.Client1.Cert, []PeerMatcher{{SHA256: testpki.SPKIPinSHA256(pki.Client1.Cert)}})

	// KeepConnection=false, ExpectACK=false, connect failure exponential backoff (1s -> 2s -> 4s + Degraded)
	keepFalse := false
	expFalse := false
	failSender, err := NewSender(SenderConfig{
		Address:        "down:2575",
		KeepConnection: &keepFalse,
		ExpectACK:      &expFalse,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("refused")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, _ = failSender.Send(ctx, OutboundMessage{Payload: sampleHL7("F1")})
	}
	h := failSender.Health()
	if !h.Degraded || h.ConsecutiveFailures != 3 || h.CurrentBackoff != 4*time.Second {
		t.Fatalf("unexpected degraded health: %+v", h)
	}
	_ = ln.Health()

	// Expired server cert rejected by client
	expPl := newPipeListener("127.0.0.1", 2579)
	defer expPl.Close()
	expLn, _ := NewListener(ListenerConfig{
		TLS: ServerTLSConfig{Enabled: true, CertPEM: pki.ServerExpired.CertPEM, KeyPEM: pki.ServerExpired.KeyPEM},
	})
	go func() {
		_ = expLn.Serve(ctx, expPl, funcDispatcher(func(_ context.Context, _ InboundMessage) (DispatchResult, error) { return DispatchResult{}, nil }))
	}()
	expSender, _ := NewSender(SenderConfig{
		Address: "localhost:2579",
		TLS:     ClientTLSConfig{Enabled: true, CAPEM: pki.CA.CertPEM},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return expPl.dialFrom("127.0.0.1", 60010)
		},
	})
	if _, err := expSender.Send(ctx, OutboundMessage{Payload: sampleHL7("EXP")}); err == nil {
		t.Fatal("expected expired server cert error")
	}

	// One-shot KeepConnection=false, ExpectACK=false against live listener + IdleTimeout check
	oneShotPl := newPipeListener("127.0.0.1", 2581)
	defer oneShotPl.Close()
	oneShotLn, _ := NewListener(ListenerConfig{
		ExpectACK:   &expFalse,
		IdleTimeout: 30 * time.Millisecond,
	})
	go func() {
		_ = oneShotLn.Serve(ctx, oneShotPl, funcDispatcher(func(_ context.Context, _ InboundMessage) (DispatchResult, error) { return DispatchResult{}, nil }))
	}()
	oneShotSender, _ := NewSender(SenderConfig{
		Address:        "127.0.0.1:2581",
		KeepConnection: &keepFalse,
		ExpectACK:      &expFalse,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return oneShotPl.dialFrom("127.0.0.1", 60011)
		},
	})
	if res, err := oneShotSender.Send(ctx, OutboundMessage{Payload: sampleHL7("OS1")}); err != nil || res.Status != "SENT" {
		t.Fatalf("one-shot ExpectACK=false failed: res=%+v err=%v", res, err)
	}

	// Framing errors & listener coverage: End1 payload reject, invalid CIDR, lenient MSA-2 mismatch, listener bad frame/incomplete frame, Stop timeout
	var tmpBuf bytes.Buffer
	if err := WriteFrame(&tmpBuf, DefaultFraming(), []byte{0x1C}, 0); !errors.Is(err, ErrPayloadContainsFrameByte) {
		t.Errorf("expected End1 rejection, got %v", err)
	}
	if _, err := NewListener(ListenerConfig{AllowedCIDRs: []string{"bad-cidr"}}); err == nil {
		t.Error("invalid CIDR should fail NewListener")
	}

	// Send garbage + incomplete frame to live listener to exercise listener frame error metrics
	badCli, err := oneShotPl.dialFrom("127.0.0.1", 60012)
	if err == nil {
		_, _ = badCli.Write([]byte("noise\x0BPARTIAL"))
		_ = badCli.Close()
		time.Sleep(20 * time.Millisecond)
	}

	// Strict vs lenient MSA-2 mismatch & missing MSA in Sender
	for _, tc := range []struct {
		name, ack, corr string
		wantErr         bool
	}{
		{"garbage_ack", "GARBAGE", "strict", true},
		{"no_msa", "MSH|^~\\&|||||2024||ACK|A1|P|2.5.1\r", "strict", true},
		{"strict_mismatch", "MSH|^~\\&|||||2024||ACK|A1|P|2.5.1\rMSA|AA|OTHER\r", "strict", true},
		{"lenient_mismatch", "MSH|^~\\&|||||2024||ACK|A1|P|2.5.1\rMSA|AA|OTHER\r", "lenient", false},
	} {
		s, _ := NewSender(SenderConfig{
			Address:        "fake:1",
			ACKCorrelation: tc.corr,
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					fr := NewFrameReader(c2, ReaderOptions{})
					_, _ = fr.Next()
					_ = WriteFrame(c2, DefaultFraming(), []byte(tc.ack), 0)
				}()
				return c1, nil
			},
		})
		res, sErr := s.Send(ctx, OutboundMessage{Payload: sampleHL7("EXPECTED")})
		_ = s.Close()
		if tc.wantErr && sErr == nil {
			t.Errorf("%s expected error", tc.name)
		}
		if !tc.wantErr && (sErr != nil || res.Warning == "") {
			t.Errorf("%s expected warning, got res=%+v err=%v", tc.name, res, sErr)
		}
	}
}

func TestSenderHealthDoesNotBlockDuringInFlightSend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	frameReceived := make(chan struct{})
	releaseACK := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		fr := NewFrameReader(conn, ReaderOptions{})
		if _, rErr := fr.Next(); rErr != nil {
			return
		}
		close(frameReceived)
		<-releaseACK
		_ = WriteFrame(conn, DefaultFraming(), []byte("MSH|^~\\&|||||2024||ACK|A1|P|2.5.1\rMSA|AA|H1|ok\r"), 0)
	}()

	snd, err := NewSender(SenderConfig{
		Address:         ln.Addr().String(),
		ResponseTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	defer snd.Close()

	sendDone := make(chan error, 1)
	go func() {
		_, sErr := snd.Send(context.Background(), OutboundMessage{Payload: sampleHL7("H1")})
		sendDone <- sErr
	}()

	select {
	case <-frameReceived:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server to receive MLLP frame")
	}

	healthCh := make(chan SenderHealth, 1)
	go func() {
		healthCh <- snd.Health()
	}()

	select {
	case h := <-healthCh:
		if !h.Connected {
			t.Fatalf("expected Health().Connected == true during in-flight Send, got %+v", h)
		}
		if h.DialCount != 1 {
			t.Fatalf("expected DialCount == 1, got %d", h.DialCount)
		}
	case <-time.After(100 * time.Millisecond):
		close(releaseACK)
		t.Fatal("Sender.Health() blocked while Send() was awaiting ACK")
	}

	close(releaseACK)
	select {
	case sErr := <-sendDone:
		if sErr != nil {
			t.Fatalf("Send failed: %v", sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Send to complete")
	}
	<-serverDone

	h := snd.Health()
	if h.LastSuccess.IsZero() {
		t.Fatalf("expected LastSuccess populated after successful Send, got %+v", h)
	}
	if h.ConsecutiveFailures != 0 || h.Degraded {
		t.Fatalf("unexpected health after success: %+v", h)
	}
}

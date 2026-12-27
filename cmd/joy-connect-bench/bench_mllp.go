// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type mllpBenchOptions struct {
	Addr         string
	Mode         string // "stored" (default, ON_RECEIPT_STORED via livestore) | "echo"
	Transport    string // "auto" (default) | "tcp" | "pipe"
	Messages     int
	Workers      int
	PayloadBytes int
	TLS          bool
	CAFile       string
	CertFile     string
	KeyFile      string
	ServerName   string
	Quick        bool
}

func defaultMLLPOptions(quick bool) mllpBenchOptions {
	if quick {
		return mllpBenchOptions{
			Mode:         "stored",
			Messages:     400,
			Workers:      4,
			PayloadBytes: 1536,
			Quick:        true,
		}
	}
	return mllpBenchOptions{
		Mode:         "stored",
		Messages:     5000,
		Workers:      8,
		PayloadBytes: 1536,
		Quick:        false,
	}
}

func runMLLPCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mllp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick", false, "Use compact CI-friendly message count")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	checkTargets := fs.Bool("check-targets", false, "Exit non-zero if §14 targets fail")
	addr := fs.String("addr", "", "External MLLP host:port (starts embedded listener if empty)")
	mode := fs.String("mode", "stored", "Embedded ACK mode: stored (sqlite+livestore T1) | echo")
	transport := fs.String("transport", "auto", "Embedded listener transport: auto | tcp | pipe")
	msgs := fs.Int("messages", 0, "Total MLLP messages to send")
	workers := fs.Int("workers", 0, "Concurrent persistent sender connections")
	payloadBytes := fs.Int("payload-bytes", 1536, "Target HL7 ADT message payload size in bytes")
	useTLS := fs.Bool("tls", false, "Enable TLS for external MLLP dial")
	caFile := fs.String("ca", "", "CA PEM file for external TLS")
	certFile := fs.String("cert", "", "Client cert PEM file for external mTLS")
	keyFile := fs.String("key", "", "Client key PEM file for external mTLS")
	serverName := fs.String("server-name", "", "Expected TLS server name")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := defaultMLLPOptions(*quick)
	opts.Addr = strings.TrimSpace(*addr)
	opts.Transport = strings.ToLower(strings.TrimSpace(*transport))
	if strings.TrimSpace(*mode) != "" {
		opts.Mode = strings.ToLower(strings.TrimSpace(*mode))
	}
	if *msgs > 0 {
		opts.Messages = *msgs
	}
	if *workers > 0 {
		opts.Workers = *workers
	}
	if *payloadBytes > 0 {
		opts.PayloadBytes = *payloadBytes
	}
	opts.TLS = *useTLS
	opts.CAFile = *caFile
	opts.CertFile = *certFile
	opts.KeyFile = *keyFile
	opts.ServerName = *serverName

	rep, targets, err := runMLLPBench(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "mllp benchmark failed: %v\n", err)
		return 1
	}
	allPass := true
	for _, t := range targets {
		if !t.Pass {
			allPass = false
		}
	}
	return emitReport(stdout, stderr, BenchReport{
		Suite:     "mllp",
		Quick:     opts.Quick,
		MLLP:      &rep,
		Targets:   targets,
		AllPassed: allPass,
	}, *asJSON, *checkTargets)
}

type storedMLLPDispatcher struct {
	live   *livestore.Store
	flowID string
}

func (d *storedMLLPDispatcher) Dispatch(ctx context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
	if d.live == nil {
		return mllp.DispatchResult{Accepted: true}, nil
	}
	mid, err := d.live.NextMessageID(ctx, d.flowID)
	if err != nil {
		return mllp.DispatchResult{}, err
	}
	err = d.live.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID:       d.flowID,
		MessageID:    mid,
		SourceNodeID: "mllp-in",
		MessageType:  "ADT^A01",
		InboundType:  "hl7v2",
		RawPayload:   msg.Raw,
		SourceMap:    msg.SourceMap,
		Preset:       flows.PresetProduction,
	})
	if err != nil {
		return mllp.DispatchResult{}, err
	}
	return mllp.DispatchResult{Accepted: true}, nil
}

func runMLLPBench(ctx context.Context, opts mllpBenchOptions) (MLLPReport, []TargetResult, error) {
	if opts.Messages <= 0 {
		opts.Messages = 400
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if opts.PayloadBytes <= 0 {
		opts.PayloadBytes = 1536
	}
	if opts.Mode == "" {
		opts.Mode = "stored"
	}

	targetAddr := opts.Addr
	var dialCtxFn func(context.Context, string, string) (net.Conn, error)
	var cleanupFn func()

	if targetAddr == "" {
		tmpDir, err := os.MkdirTemp("", "joy-bench-mllp-*")
		if err != nil {
			return MLLPReport{}, nil, err
		}

		var live *livestore.Store
		var db *sqlite.Store
		if opts.Mode == "stored" {
			db, err = sqlite.Open(ctx, sqlite.Options{
				Path:       filepath.Join(tmpDir, "mllp_bench.db"),
				Durability: sqlite.DurabilityNormal,
				Clock:      clock.Real(),
			})
			if err != nil {
				_ = os.RemoveAll(tmpDir)
				return MLLPReport{}, nil, err
			}
			live, err = livestore.New(db, clock.Real(), nil)
			if err != nil {
				_ = db.Close()
				_ = os.RemoveAll(tmpDir)
				return MLLPReport{}, nil, err
			}
		}

		ln, dFn, addrStr, err := openBenchListener(opts.Transport)
		if err != nil {
			if db != nil {
				_ = db.Close()
			}
			_ = os.RemoveAll(tmpDir)
			return MLLPReport{}, nil, err
		}
		targetAddr = addrStr
		dialCtxFn = dFn

		listener, err := mllp.NewListener(mllp.ListenerConfig{
			FlowID:         "bench-mllp",
			ConnectorName:  "bench-src",
			MaxConnections: opts.Workers*2 + 16,
			ACKMode:        mllp.ACKModeOriginal,
		})
		if err != nil {
			_ = ln.Close()
			if db != nil {
				_ = db.Close()
			}
			_ = os.RemoveAll(tmpDir)
			return MLLPReport{}, nil, err
		}

		srvCtx, cancelSrv := context.WithCancel(ctx)
		disp := &storedMLLPDispatcher{live: live, flowID: "bench-mllp"}
		var srvWG sync.WaitGroup
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			_ = listener.Serve(srvCtx, ln, disp)
		}()

		cleanupFn = func() {
			cancelSrv()
			stopCtx, c2 := context.WithTimeout(context.Background(), 5*time.Second)
			_ = listener.Stop(stopCtx)
			c2()
			srvWG.Wait()
			if db != nil {
				_ = db.Close()
			}
			_ = os.RemoveAll(tmpDir)
		}
		defer cleanupFn()
	}

	_ = cleanupFn
	// Pre-allocate senders (1 persistent connection per worker).
	keepConn := true
	senders := make([]*mllp.Sender, opts.Workers)
	for i := 0; i < opts.Workers; i++ {
		s, err := mllp.NewSender(mllp.SenderConfig{
			FlowID:         "bench-mllp",
			ConnectorName:  fmt.Sprintf("worker-%d", i),
			Address:        targetAddr,
			KeepConnection: &keepConn,
			ACKCorrelation: "strict",
			DialContext:    dialCtxFn,
			TLS: mllp.ClientTLSConfig{
				Enabled:        opts.TLS,
				CAFile:         opts.CAFile,
				ClientCertFile: opts.CertFile,
				ClientKeyFile:  opts.KeyFile,
				ServerName:     opts.ServerName,
			},
		})
		if err != nil {
			return MLLPReport{}, nil, err
		}
		senders[i] = s
		defer func(snd *mllp.Sender) { _ = snd.Close() }(s)
	}

	// Pre-build sample padded HL7 payloads to exclude test generator allocations from measurement.
	payloads := make([][]byte, opts.Messages)
	ctrlIDs := make([]string, opts.Messages)
	padOBX := buildOBXPad(opts.PayloadBytes)
	for i := 0; i < opts.Messages; i++ {
		cid := fmt.Sprintf("B%08d", i+1)
		ctrlIDs[i] = cid
		payloads[i] = buildBenchHL7(cid, padOBX)
	}

	// Warm up connections so TCP handshake doesn't skew latency percentiles.
	for i := 0; i < opts.Workers; i++ {
		cid := fmt.Sprintf("WARM%04d", i+1)
		if _, err := senders[i].Send(ctx, mllp.OutboundMessage{
			Payload:   buildBenchHL7(cid, padOBX),
			ControlID: cid,
		}); err != nil {
			return MLLPReport{}, nil, fmt.Errorf("warmup worker %d: %w", i, err)
		}
	}
	runtime.GC()

	samples := make([]time.Duration, opts.Messages)
	var next atomic.Int64
	var firstErr atomic.Value

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func(snd *mllp.Sender) {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= opts.Messages {
					return
				}
				t0 := time.Now()
				_, sErr := snd.Send(ctx, mllp.OutboundMessage{
					Payload:   payloads[idx],
					ControlID: ctrlIDs[idx],
				})
				samples[idx] = time.Since(t0)
				if sErr != nil {
					firstErr.CompareAndSwap(nil, sErr)
					return
				}
			}
		}(senders[w])
	}
	wg.Wait()
	elapsed := time.Since(start)

	if v := firstErr.Load(); v != nil {
		return MLLPReport{}, nil, v.(error)
	}

	stats := computeLatencyStats(samples)
	tp := float64(opts.Messages) / elapsed.Seconds()
	rep := MLLPReport{
		Address:     targetAddr,
		Mode:        opts.Mode,
		Messages:    opts.Messages,
		Workers:     opts.Workers,
		PayloadSize: len(payloads[0]),
		ElapsedMs:   durMs(elapsed),
		Throughput:  round3(tp),
		Latency:     stats,
	}
	targets := []TargetResult{
		{
			Name:   "mllp_throughput",
			Actual: fmt.Sprintf("%.1f msg/s", rep.Throughput),
			Target: ">= 500.0 msg/s",
			Pass:   rep.Throughput >= 500.0,
		},
		{
			Name:   "mllp_ack_p99",
			Actual: fmt.Sprintf("%.3f ms", stats.P99Ms),
			Target: "< 20.000 ms",
			Pass:   stats.P99Ms < 20.0,
		},
	}
	return rep, targets, nil
}

func buildOBXPad(targetBytes int) string {
	baseLen := len(buildBenchHL7("B00000000", ""))
	if targetBytes <= baseLen {
		return ""
	}
	var b strings.Builder
	seg := 1
	for baseLen+b.Len() < targetBytes {
		fmt.Fprintf(&b, "OBX|%d|ST|99999-%d^BenchNote^LN||Benchmark Clinical Payload Padding Segment Number %03d Reference Observation Text||||||F\r", seg, seg, seg)
		seg++
	}
	return b.String()
}

func buildBenchHL7(ctrlID, padOBX string) []byte {
	msg := fmt.Sprintf(
		"MSH|^~\\&|BENCH_HIS|MAIN_CAMPUS|JOY_CONNECT|PROD|20261213100000||ADT^A01|%s|P|2.5.1|||AL|NE\r"+
			"EVN|A01|20261213100000\r"+
			"PID|1||MRN-%s^^^CAMPUS^MR||Patient^Bench^A||19820315|M|||100 Health Way^^Boston^MA^02115||(617)555-0100|||M||ACC-%s\r"+
			"PV1|1|I|ICU^204^B^MAIN||||101010^Attending^Alice^Dr|||SUR||||ADM|||101010^Attending^Alice|||COM|||||||||||||||||||||||20261213095500\r%s",
		ctrlID, ctrlID, ctrlID, padOBX,
	)
	return []byte(msg)
}

type pipeListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2575},
		ch:     make(chan net.Conn, 64),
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

func (p *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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

func openBenchListener(mode string) (net.Listener, func(context.Context, string, string) (net.Conn, error), string, error) {
	if mode == "pipe" {
		pl := newPipeListener()
		return pl, pl.dial, "inproc-pipe", nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		addr := ln.Addr().String()
		probeConn, dErr := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if dErr == nil {
			_ = probeConn.Close()
			if c, aErr := ln.Accept(); aErr == nil {
				_ = c.Close()
			}
			return ln, nil, addr, nil
		}
		_ = ln.Close()
		if mode == "tcp" {
			return nil, nil, "", dErr
		}
	} else if mode == "tcp" {
		return nil, nil, "", err
	}
	pl := newPipeListener()
	return pl, pl.dial, "inproc-pipe", nil
}

// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

type benchAckDispatcher struct{}

func (benchAckDispatcher) Dispatch(context.Context, InboundMessage) (DispatchResult, error) {
	return DispatchResult{Accepted: true}, nil
}

func BenchmarkMLLPLoopbackRoundTrip(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		ln         net.Listener
		dialCtx    func(context.Context, string, string) (net.Conn, error)
		targetAddr = "127.0.0.1:2575"
	)
	if realLn, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		if probe, dErr := net.DialTimeout("tcp", realLn.Addr().String(), 500*time.Millisecond); dErr == nil {
			_ = probe.Close()
			if srvConn, aErr := realLn.Accept(); aErr == nil {
				_ = srvConn.Close()
			}
			ln = realLn
			targetAddr = realLn.Addr().String()
		} else {
			_ = realLn.Close()
		}
	}
	if ln == nil {
		pl := newPipeListener("127.0.0.1", 2575)
		ln = pl
		dialCtx = func(_ context.Context, _, _ string) (net.Conn, error) {
			return pl.dialFrom("127.0.0.1", 50001)
		}
	}
	defer ln.Close()

	l, err := NewListener(ListenerConfig{
		FlowID:        "bench",
		ConnectorName: "in",
		ACKMode:       ACKModeOriginal,
	})
	if err != nil {
		b.Fatal(err)
	}
	go func() { _ = l.Serve(ctx, ln, benchAckDispatcher{}) }()
	defer func() {
		stopCtx, c := context.WithTimeout(context.Background(), 2*time.Second)
		_ = l.Stop(stopCtx)
		c()
	}()

	keepConn := true
	sender, err := NewSender(SenderConfig{
		FlowID:         "bench",
		ConnectorName:  "out",
		Address:        targetAddr,
		KeepConnection: &keepConn,
		ACKCorrelation: "strict",
		DialContext:    dialCtx,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()

	pad := strings.Repeat("OBX|1|ST|NOTE||Padding clinical message observation payload text||||||F\r", 15)
	msg := []byte("MSH|^~\\&|HIS|HOSP|JOY|PROD|20261213100000||ADT^A01|BM10001|P|2.5.1\rPID|1||MRN10001||Doe^Jane||19800101|F\r" + pad)

	if _, err := sender.Send(ctx, OutboundMessage{Payload: msg, ControlID: "BM10001"}); err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	var seq int
	for b.Loop() {
		seq++
		_ = fmt.Sprintf("BM%05d", seq)
		if _, err := sender.Send(ctx, OutboundMessage{Payload: msg, ControlID: "BM10001"}); err != nil {
			b.Fatal(err)
		}
	}
}

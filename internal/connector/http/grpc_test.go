// SPDX-License-Identifier: MPL-2.0

package http

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, errors.New("listener closed")
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) Dial(ctx context.Context, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, errors.New("listener closed")
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "inproc-pipe" }

func TestGRPCUnaryRawCodecOverNetPipe(t *testing.T) {
	ctx := context.Background()
	lis := newPipeListener()
	defer func() { _ = lis.Close() }()

	srv := NewGRPCServer(func(_ context.Context, fullMethod string, payload []byte, md metadata.MD) ([]byte, error) {
		if fullMethod == "/acme.Health/Fail" {
			return nil, status.Error(codes.Unavailable, "try again")
		}
		trace := ""
		if vals := md.Get("x-trace"); len(vals) > 0 {
			trace = vals[0]
		}
		return append([]byte(fullMethod+":"+trace+":"), payload...), nil
	})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	cli, err := NewGRPCClient(GRPCClientOptions{
		Target:   "passthrough:///pipe",
		Dialer:   lis.Dial,
		DialOpts: []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())},
	})
	if err != nil {
		t.Fatalf("NewGRPCClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	wrapped, err := WrapBytesProto([]byte("ping"))
	if err != nil || len(wrapped) == 0 {
		t.Fatalf("WrapBytesProto: %v", err)
	}

	out, err := cli.InvokeUnary(ctx, "/acme.Health/Echo", wrapped, map[string]string{"x-trace": "t1"})
	if err != nil {
		t.Fatalf("InvokeUnary: %v", err)
	}
	wantPrefix := "/acme.Health/Echo:t1:"
	if string(out[:len(wantPrefix)]) != wantPrefix {
		t.Fatalf("unexpected gRPC response: %q", string(out))
	}

	if _, err := cli.InvokeUnary(ctx, "/acme.Health/Fail", nil, nil); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected transient KindBusy for UNAVAILABLE, got %v", err)
	}
}

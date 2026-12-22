//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"net"
	"testing"

	httpconn "github.com/pjlammertyn/joy-connect/internal/connector/http"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestInteropGRPCUnaryLoopback(t *testing.T) {
	ln, dialFn, target := listenOrPipe(t, 50051)
	defer ln.Close()

	srv := httpconn.NewGRPCServer(func(_ context.Context, fullMethod string, payload []byte, md metadata.MD) ([]byte, error) {
		if fullMethod == "/joy.interop.v1.Echo/Fail" {
			return nil, status.Error(codes.InvalidArgument, "bad interop request")
		}
		var req wrapperspb.BytesValue
		if err := proto.Unmarshal(payload, &req); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "decode protobuf: %v", err)
		}
		trace := ""
		if vals := md.Get("x-trace-id"); len(vals) > 0 {
			trace = vals[0]
		}
		return httpconn.WrapBytesProto(append(req.Value, []byte(":"+trace)...))
	})
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	opts := httpconn.GRPCClientOptions{Target: target}
	if dialFn != nil {
		opts.Target = ""
		opts.Dialer = func(ctx context.Context, addr string) (net.Conn, error) {
			return dialFn(ctx, "tcp", addr)
		}
	} else {
		opts.DialOpts = []grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		}
	}
	cl, err := httpconn.NewGRPCClient(opts)
	if err != nil {
		t.Fatalf("NewGRPCClient: %v", err)
	}
	defer cl.Close()

	reqWire, err := httpconn.WrapBytesProto([]byte("hello-grpc"))
	if err != nil {
		t.Fatal(err)
	}
	respWire, err := cl.InvokeUnary(context.Background(), "/joy.interop.v1.Echo/Send", reqWire, map[string]string{
		"x-trace-id": "interop-42",
	})
	if err != nil {
		t.Fatalf("InvokeUnary: %v", err)
	}
	var resp wrapperspb.BytesValue
	if err := proto.Unmarshal(respWire, &resp); err != nil {
		t.Fatal(err)
	}
	if string(resp.Value) != "hello-grpc:interop-42" {
		t.Fatalf("gRPC response = %q, want hello-grpc:interop-42", string(resp.Value))
	}

	if _, err := cl.InvokeUnary(context.Background(), "/joy.interop.v1.Echo/Fail", reqWire, nil); err == nil {
		t.Fatal("expected gRPC InvalidArgument error")
	}
}

// SPDX-License-Identifier: MPL-2.0

package http

import (
	"context"
	"io"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const rawCodecName = "joyconnect-raw"

type rawCodec struct{}

func (rawCodec) Name() string { return rawCodecName }

func (rawCodec) Marshal(v any) ([]byte, error) {
	switch x := v.(type) {
	case []byte:
		return x, nil
	case *[]byte:
		if x == nil {
			return nil, nil
		}
		return *x, nil
	case proto.Message:
		return proto.Marshal(x)
	default:
		return nil, status.Errorf(codes.Internal, "rawCodec cannot marshal %T", v)
	}
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	switch x := v.(type) {
	case *[]byte:
		*x = append((*x)[:0], data...)
		return nil
	case proto.Message:
		return proto.Unmarshal(data, x)
	default:
		return status.Errorf(codes.Internal, "rawCodec cannot unmarshal into %T", v)
	}
}

func init() {
	encoding.RegisterCodec(rawCodec{})
}

// WrapBytesProto wraps raw bytes in a standard protobuf BytesValue for metadata/compatibility checks.
func WrapBytesProto(b []byte) ([]byte, error) {
	return proto.Marshal(wrapperspb.Bytes(b))
}

// GRPCInboundFunc handles an incoming unary gRPC invocation (full method, request payload bytes, incoming metadata).
type GRPCInboundFunc func(ctx context.Context, fullMethod string, payload []byte, md metadata.MD) ([]byte, error)

// GRPCAuthFunc optionally authenticates/authorizes incoming unary gRPC calls before handler invocation.
type GRPCAuthFunc func(ctx context.Context, fullMethod string, md metadata.MD) error

// NewGRPCServer builds a *grpc.Server that accepts arbitrary unary protobuf payloads via rawCodec.
func NewGRPCServer(handler GRPCInboundFunc) *grpc.Server {
	return NewGRPCServerWithAuth(handler, nil)
}

// NewGRPCServerWithAuth builds a *grpc.Server enforcing an optional auth interceptor before handler invocation.
func NewGRPCServerWithAuth(handler GRPCInboundFunc, authFn GRPCAuthFunc, extraOpts ...grpc.ServerOption) *grpc.Server {
	opts := make([]grpc.ServerOption, 0, len(extraOpts)+2)
	opts = append(opts, extraOpts...)
	opts = append(opts,
		grpc.ForceServerCodec(rawCodec{}),
		grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
			method, ok := grpc.MethodFromServerStream(stream)
			if !ok {
				return status.Error(codes.Internal, "missing method name")
			}
			md, _ := metadata.FromIncomingContext(stream.Context())
			if authFn != nil {
				if err := authFn(stream.Context(), method, md); err != nil {
					if _, isStatus := status.FromError(err); isStatus {
						return err
					}
					return status.Error(codes.Unauthenticated, "unauthorized")
				}
			}
			var reqBytes []byte
			if err := stream.RecvMsg(&reqBytes); err != nil {
				if err == io.EOF {
					reqBytes = nil
				} else {
					return err
				}
			}
			if handler == nil {
				return status.Error(codes.Unimplemented, "no handler configured")
			}
			respBytes, err := handler(stream.Context(), method, reqBytes, md)
			if err != nil {
				return err
			}
			return stream.SendMsg(respBytes)
		}),
	)
	return grpc.NewServer(opts...)
}

// GRPCClientOptions configures a unary gRPC outbound client.
type GRPCClientOptions struct {
	Target   string
	Dialer   func(ctx context.Context, addr string) (net.Conn, error)
	DialOpts []grpc.DialOption
}

// GRPCClient invokes unary gRPC methods with raw byte payloads.
type GRPCClient struct {
	conn *grpc.ClientConn
}

// NewGRPCClient dials target (pass net.Pipe dialer for sandboxed or in-process testing).
func NewGRPCClient(opts GRPCClientOptions) (*GRPCClient, error) {
	dialOpts := make([]grpc.DialOption, 0, len(opts.DialOpts)+3)
	dialOpts = append(dialOpts, grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})))
	if opts.Dialer != nil {
		dialOpts = append(dialOpts, grpc.WithContextDialer(opts.Dialer))
	}
	dialOpts = append(dialOpts, opts.DialOpts...)
	target := opts.Target
	if target == "" {
		target = "passthrough:///inproc"
	}
	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "grpc.dial_failed", "create gRPC client", err)
	}
	return &GRPCClient{conn: conn}, nil
}

// InvokeUnary calls fullMethod (e.g. "/pkg.Svc/Do") passing raw request bytes and outgoing headers.
func (c *GRPCClient) InvokeUnary(ctx context.Context, fullMethod string, req []byte, headers map[string]string) ([]byte, error) {
	if c == nil || c.conn == nil {
		return nil, errs.New(errs.KindValidation, "grpc.nil_client", "gRPC client closed")
	}
	callCtx := ctx
	if len(headers) > 0 {
		pairs := make([]string, 0, len(headers)*2)
		for k, v := range headers {
			pairs = append(pairs, k, v)
		}
		callCtx = metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...))
	}
	var resp []byte
	if err := c.conn.Invoke(callCtx, fullMethod, req, &resp); err != nil {
		st, _ := status.FromError(err)
		if st.Code() == codes.Unavailable || st.Code() == codes.DeadlineExceeded || st.Code() == codes.ResourceExhausted {
			return nil, errs.Wrap(errs.KindBusy, "grpc.transient", st.Message(), err)
		}
		return nil, errs.Wrap(errs.KindBadRequest, "grpc.call_failed", st.Message(), err)
	}
	return resp, nil
}

// Close closes the underlying ClientConn.
func (c *GRPCClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

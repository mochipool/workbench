// Package grpcwire is what every gRPC service between two spo processes shares
// (ADR 0018): the hello that comes before HTTP/2, the limits, the codec, and the
// net.Conn over a stream of the tunnel. The generated code of spo/api is below it;
// tools/gen-proto.sh writes it.
//
// It has no key and decides nothing: who may connect and what a hello must say is
// the caller's.
package grpcwire

import (
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/grpclog"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// gRPC logs to the standard error, what a peer said included. Nothing of it is for
// the operator: what matters is an error of a call here.
func init() { grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, io.Discard)) }

const (
	// MaxHeaderBytes bounds the headers of one call. The library's own is 16 MiB.
	MaxHeaderBytes = 8 << 10
	// overhead is what the encoding of a message with one field of bytes adds to it:
	// the tag and a length below 2 MiB.
	overhead = 4
	// streamWindow is how much of one stream a peer may send before this side has
	// read it. A fixed window also turns the library's bandwidth probes off.
	streamWindow = 256 << 10
	connWindow   = 1 << 20
)

// ErrMessage is the error of a message that is not of the contract.
var ErrMessage = errors.New("a message that the contract does not allow")

// ErrDeadline: a call took longer than it may.
var ErrDeadline = errors.New("the call reached its deadline")

// Limits of one kind of connection. Without a Ping and an Age the caller ends the
// connection itself.
type Limits struct {
	// Message is the longest field of bytes of a message.
	Message int
	// Streams is how many calls may run at once on a connection.
	Streams uint32
	// Handshake bounds everything before the first call can arrive.
	Handshake time.Duration
	// Ping is when a side that heard nothing asks, Silence when it gives up. The
	// library raises Ping to 10 s for a client and to 1 s for a server.
	Ping, Silence time.Duration
	// Age is how long a connection may live, and also the deadline of its calls that
	// last as long as it does.
	Age time.Duration
}

// ageGrace is what the calls of a connection at its Age have to end.
const ageGrace = 10 * time.Second

// ServerOptions are the options of every gRPC server of the program. There is no
// compressor, no reflection and no channelz: internal/archtest keeps their packages
// out of the build.
//
// spec: SPO-Xpeerlink-SEC-905
func ServerOptions(l Limits, c credentials.TransportCredentials) []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.Creds(c),
		grpc.ForceServerCodecV2(codec{l.Message}),
		grpc.MaxRecvMsgSize(l.Message + overhead),
		grpc.MaxSendMsgSize(l.Message + overhead),
		grpc.MaxConcurrentStreams(l.Streams),
		grpc.MaxHeaderListSize(MaxHeaderBytes),
		grpc.ConnectionTimeout(l.Handshake),
		grpc.StaticStreamWindowSize(streamWindow),
		grpc.StaticConnWindowSize(connWindow),
		grpc.WaitForHandlers(true),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: l.Ping, Timeout: l.Silence - l.Ping, MaxConnectionAge: l.Age, MaxConnectionAgeGrace: ageGrace}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 5 * time.Second}),
	}
}

// DialOptions are the options of every gRPC client of the program. The connection is
// made already: nothing here resolves a name, reads a proxy setting or dials again.
func DialOptions(l Limits, c credentials.TransportCredentials) []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithTransportCredentials(c),
		grpc.WithDefaultCallOptions(grpc.ForceCodecV2(codec{l.Message}), grpc.MaxCallRecvMsgSize(l.Message+overhead), grpc.MaxCallSendMsgSize(l.Message+overhead)),
		grpc.WithMaxHeaderListSize(MaxHeaderBytes),
		grpc.WithStaticStreamWindowSize(streamWindow),
		grpc.WithStaticConnWindowSize(connWindow),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: l.Ping, Timeout: l.Silence - l.Ping}),
		grpc.WithNoProxy(),
		grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(),
		grpc.WithDisableHealthCheck(),
		grpc.WithIdleTimeout(0),
		grpc.WithUserAgent("spo"),
		grpc.WithConnectParams(grpc.ConnectParams{MinConnectTimeout: l.Handshake}),
	}
}

// codec is protobuf, strict: a message has no field that this version does not know
// and no field of bytes beyond the limit. A new field needs a new package version.
//
// spec: SPO-Xpeerlink-SEC-906
type codec struct{ limit int }

var _ encoding.CodecV2 = codec{}

func (codec) Name() string { return "proto" }

func (codec) Marshal(v any) (mem.BufferSlice, error) {
	m, ok := v.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("grpcwire: %T is not a message", v)
	}
	b, err := proto.Marshal(m)
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (c codec) Unmarshal(data mem.BufferSlice, v any) error {
	m, ok := v.(proto.Message)
	if !ok {
		return fmt.Errorf("grpcwire: %T is not a message", v)
	}
	if data.Len() > c.limit+overhead {
		return ErrMessage
	}
	b := data.MaterializeToBuffer(mem.DefaultBufferPool())
	defer b.Free()
	return Decode(b.ReadOnlyData(), m) // the decoder copies
}

// Decode is the strict decoding of a flat message.
func Decode(b []byte, m proto.Message) error {
	if len(b) > math.MaxInt32 || proto.Unmarshal(b, m) != nil || len(m.ProtoReflect().GetUnknown()) != 0 {
		return ErrMessage
	}
	return nil
}

// Reason is why a call over c failed. The text of a status may be the peer's, so it is
// not repeated: the operator reads what this side saw, or the code.
//
// spec: SPO-Xpeerlink-SEC-908
func Reason(c *Conn, err error) error {
	if cause := c.Cause(); cause != nil {
		return cause
	}
	switch code := status.Code(err); code {
	case codes.DeadlineExceeded:
		return ErrDeadline
	case codes.Unimplemented:
		return ErrOtherService
	default:
		return fmt.Errorf("the call ended (%s)", code)
	}
}

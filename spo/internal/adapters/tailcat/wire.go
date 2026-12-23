// Package tailcat is the network transport (SPO-Xparty-IF-005, IF-006),
// built on github.com/tailscale/tailcat. It is the only package that may
// import tailcat or tailscale.com (archtest, concern T1).
//
// The adapter moves envelope bytes and holds no application state
// (SPO-Xparty-SEC-003): it does no store I/O, it receives its keys as
// *secret.Buffer and hands generated ones back, and it never decides whether
// an envelope is acceptable. Its one question to the caller is the Admit
// callback on the hello of a connection.
//
// What the layers give (ADR 0005): tailcat's WireGuard tunnel with the
// pre-shared key hides traffic from the DERP server and admits only allow-listed
// node keys; the hello and the gRPC service (spo.coordinator.v1, ADR 0018) bound
// what a peer can make us do;
// the envelope inside gives authenticity, confidentiality and authorisation
// regardless of both (SPO-Xparty-SEC-002).
package tailcat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/coordinatorv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// serviceName is what a hello asks for.
const serviceName = "spo.coordinator.v1"

// MaxFrame bounds one envelope. A frame, here and in the limits, is one envelope:
// the hello, one Submit, or one message of Collect.
const MaxFrame = party.MaxEnvelopeBytes

// Limits (SPO-Xparty-INV-019, concern T7).
const (
	MaxFramesPerConn        = 64               // frames read on one connection, the hello included
	IdleTimeout             = 30 * time.Second // between frames, and for one frame to arrive
	MaxConns                = 16               // concurrent connections
	MaxConnsPerKeyPerMinute = 6                // new connections per node key per minute
	MaxLivePerKey           = 2                // live connections per node key (SPO-Xparty-INV-022)
	MaxConnLifetime         = 10 * time.Minute // a connection is closed this long after it opened
)

// collectWait is how long an envelope waits for the call that would carry it.
const collectWait = 3 * time.Second

// DefaultPort is the one TCP port the coordinator serves.
const DefaultPort uint16 = 7345

var (
	errProtocol = errors.New("tailcat: the peer broke the protocol")
	errIdle     = errors.New("tailcat: the connection was idle for too long")
	errAge      = errors.New("tailcat: the connection reached its age")
)

// wireLimits has no ping: a connection ends when no envelope came for the idle time,
// and an answer to a ping must not keep it.
func wireLimits(l Limits) grpcwire.Limits {
	return grpcwire.Limits{Message: MaxFrame, Streams: 4, Handshake: l.Idle}
}

// peerConn is one connection: of a server with an admitted signer, or of a client.
type peerConn struct {
	w *grpcwire.Conn

	mu  sync.Mutex // one envelope at a time towards the peer
	out grpc.ServerStreamingServer[pb.CollectResponse]

	// the rest is the server's
	peer    party.NodeKey
	fp      party.Fingerprint
	max     int           // frames of this connection
	calls   atomic.Int32  // Submit
	streams atomic.Int32  // Collect
	collect chan struct{} // closed when out is there
	idle    *time.Timer
}

func (pc *peerConn) end(why error) { pc.w.Abort(why) }

// ---- the hello as transport credentials ----------------------------------------------

type authInfo struct {
	credentials.CommonAuthInfo
	pc *peerConn
}

func (authInfo) AuthType() string { return "spo-hello" }

func (pc *peerConn) authInfo() authInfo {
	return authInfo{credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity}, pc}
}

// wireConn hands the connection to the credentials.
type wireConn struct {
	*grpcwire.Conn
	pc *peerConn
}

// creds runs the hello before HTTP/2: gRPC reads and writes nothing until it is over.
//
// spec: SPO-Xpeerlink-SEC-902
type creds struct {
	client func() (*peerConn, error)
	server func(*peerConn) error
}

func (h creds) ClientHandshake(_ context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if h.client == nil {
		return nil, nil, errors.New("tailcat: these credentials are a server's")
	}
	pc, err := h.client()
	if err != nil {
		return nil, nil, err
	}
	return grpcwire.ClientFrames(raw, MaxFramesPerConn), pc.authInfo(), nil
}

func (h creds) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	c, ok := raw.(wireConn)
	if !ok || h.server == nil {
		return nil, nil, errors.New("tailcat: a connection that did not come through the tunnel")
	}
	if err := h.server(c.pc); err != nil {
		c.pc.end(err)
		return nil, nil, err
	}
	return grpcwire.ServerFrames(raw, c.pc.max+1), c.pc.authInfo(), nil // a Submit for each frame but the hello, one Collect, and one that tapCall refuses
}

func (creds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "spo-hello"}
}
func (h creds) Clone() credentials.TransportCredentials { return h }
func (creds) OverrideServerName(string) error           { return nil }

// ---- the service ----------------------------------------------------------------------

func connOf(ctx context.Context) *peerConn {
	if p, ok := grpcpeer.FromContext(ctx); ok {
		if a, ok := p.AuthInfo.(authInfo); ok {
			return a.pc
		}
	}
	return nil
}

// refuse ends the connection of a call that the contract does not have.
func refuse(ctx context.Context) error {
	if pc := connOf(ctx); pc != nil {
		pc.end(errProtocol)
	}
	return status.Error(codes.Unimplemented, "")
}

// tapCall counts each call before gRPC makes anything for it, one that is reset at
// once included: the hello, the envelopes and the one Collect.
//
// spec: SPO-Xparty-INV-019, SPO-Xpeerlink-SEC-903
func tapCall(ctx context.Context, i *tap.Info) (context.Context, error) {
	pc := connOf(ctx)
	if pc == nil {
		return nil, status.Error(codes.Unauthenticated, "")
	}
	switch i.FullMethodName {
	case pb.Coordinator_Submit_FullMethodName:
		if int(pc.calls.Add(1)) >= pc.max { // the hello was the first
			return nil, refuse(ctx)
		}
		return ctx, nil
	case pb.Coordinator_Collect_FullMethodName:
		if pc.streams.Add(1) > 1 {
			return nil, refuse(ctx)
		}
		return ctx, nil
	}
	return nil, refuse(ctx)
}

// hasDeadline ends a connection whose call says no deadline.
func hasDeadline(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok {
		return refuse(ctx)
	}
	return nil
}

func newGRPC(s *Server) *grpc.Server {
	srv := grpc.NewServer(append(grpcwire.ServerOptions(wireLimits(s.lim), creds{server: s.greet}),
		grpc.InTapHandle(tapCall),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			if err := hasDeadline(ctx); err != nil {
				return nil, err
			}
			return next(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, st grpc.ServerStream, _ *grpc.StreamServerInfo, next grpc.StreamHandler) error {
			if err := hasDeadline(st.Context()); err != nil {
				return err
			}
			return next(srv, st)
		}))...)
	pb.RegisterCoordinatorServer(srv, service{s: s})
	return srv
}

type service struct {
	pb.UnimplementedCoordinatorServer
	s *Server
}

func (v service) Submit(ctx context.Context, m *pb.SubmitRequest) (*pb.SubmitResponse, error) {
	pc := connOf(ctx)
	if len(m.GetSealed()) == 0 || len(m.GetSealed()) > MaxFrame {
		return nil, refuse(ctx)
	}
	if !v.s.take(m.GetSealed(), pc) {
		pc.end(errIdle)
		return nil, status.Error(codes.Unavailable, "")
	}
	return &pb.SubmitResponse{}, nil
}

func (service) Collect(_ *pb.CollectRequest, st grpc.ServerStreamingServer[pb.CollectResponse]) error {
	pc := connOf(st.Context())
	pc.mu.Lock()
	first := pc.out == nil
	if first {
		pc.out = st
		close(pc.collect)
	}
	pc.mu.Unlock()
	if !first {
		return refuse(st.Context())
	}
	<-pc.w.Closed()
	pc.mu.Lock() // nothing is being sent when the call returns
	defer pc.mu.Unlock()
	return nil
}

// push sends one envelope to the signer and returns when its bytes have left, within
// the idle time and ctx. A write that is cut short ends the connection.
func (pc *peerConn) push(ctx context.Context, idle time.Duration, envelope []byte) error {
	wctx, cancel := context.WithTimeout(ctx, idle)
	defer cancel()
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	// The signer calls Collect behind its hello. One that does not has no route, and
	// does not hold the program, which serves every signer in one loop.
	late := time.NewTimer(min(idle, collectWait))
	defer late.Stop()
	select {
	case <-pc.collect:
	case <-late.C:
		return envelopeport.ErrNoRoute
	case <-pc.w.Closed():
		return envelopeport.ErrNoRoute
	case <-wctx.Done():
		return fail(errIdle)
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	defer context.AfterFunc(wctx, func() { pc.end(errIdle) })()
	before := pc.w.Written()
	err := pc.out.Send(&pb.CollectResponse{Sealed: envelope})
	if err == nil {
		err = pc.w.WaitWritten(wctx, before+int64(len(envelope)))
	}
	if err != nil {
		err = grpcwire.Reason(pc.w, err)
		pc.end(err)
		return fail(fmt.Errorf("tailcat: sending: %w", err))
	}
	return nil
}

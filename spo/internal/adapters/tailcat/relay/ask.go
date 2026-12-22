package relay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"go4.org/mem"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
	"google.golang.org/protobuf/proto"
	"tailscale.com/types/key"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/relayv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/platform/tunnelenv"
)

// The relay's own questions (spo.relay.v1), beside the packets of the tunnels on the
// same TLS port.

// askProto is what a client asks for in TLS (ALPN). A relay from before it refuses the
// connection there.
const askProto = "spo.relay.v1"

const (
	// proofLabel says what the box of a Proof is for: the same tunnel key makes boxes
	// for DERP servers, and neither passes for the other.
	proofLabel = "spo.relay.v1 proof\n"
	// askTime is what one connection has in all: the proof and one question.
	askTime = 15 * time.Second
	// maxHandshakeMessage bounds each message before HTTP/2.
	maxHandshakeMessage = 256
	keySize             = 32
)

// errNoQuestions: the server took the connection for another protocol.
var errNoQuestions = errors.New("the relay does not know the protocol of the questions")

// noProtocol says whether the server refused the protocol in TLS. The alert has no
// exported type.
func noProtocol(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error" && op.Err.Error() == "tls: no application protocol"
}

var errAsk = errors.New("the client did not prove an admitted key")

// proofText is what the box holds: the label and a secret of this TLS connection, so
// that a proof is good on one connection only.
func proofText(c *tls.Conn) ([]byte, error) {
	st := c.ConnectionState()
	b, err := st.ExportKeyingMaterial("EXPORTER-spo-relay-v1", nil, 32)
	if err != nil {
		return nil, err
	}
	return append([]byte(proofLabel), b...), nil
}

// proofCreds proves a tunnel key before HTTP/2, on a TLS connection that is there
// already. gRPC reads no byte of a client that has not passed it.
//
// spec: SPO-Xrelay-SEC-900
type proofCreds struct {
	handshake func(*tls.Conn) error
	frames    func(net.Conn, int) net.Conn
}

// proved is a connection whose client holds an admitted key.
type proved struct {
	credentials.CommonAuthInfo
	c     net.Conn
	calls *atomic.Int32
}

func (proved) AuthType() string { return "spo-relay-proof" }

func (p proofCreds) run(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	c, ok := raw.(*tls.Conn)
	if a, is := raw.(*asked); is {
		c, ok = a.Conn, true
	}
	if !ok {
		return nil, nil, errors.New("a connection without TLS")
	}
	if err := p.handshake(c); err != nil {
		return nil, nil, err
	}
	return p.frames(raw, 2), proved{credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity}, raw, new(atomic.Int32)}, nil
}

func (p proofCreds) ClientHandshake(_ context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return p.run(raw)
}
func (p proofCreds) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return p.run(raw)
}
func (proofCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "spo-relay-proof"}
}
func (p proofCreds) Clone() credentials.TransportCredentials { return p }
func (proofCreds) OverrideServerName(string) error           { return nil }

func askLimits() grpcwire.Limits {
	return grpcwire.Limits{Message: 1 << 10, Streams: 1, Handshake: askTime, Age: askTime}
}

// ask serves the questions.
type ask struct {
	g     *gate
	own   key.NodePrivate // made at each start, for the boxes of the proofs only
	rpc   *grpc.Server
	queue chan net.Conn
	ctx   context.Context
	stop  func()
}

type service struct{ pb.UnimplementedRelayServer }

func (service) Check(context.Context, *pb.CheckRequest) (*pb.CheckResponse, error) {
	return &pb.CheckResponse{}, nil
}

// oneQuestion lets a connection ask what the contract has, once, and ends it for
// anything else.
//
// spec: SPO-Xrelay-SEC-900
func oneQuestion(ctx context.Context, i *tap.Info) (context.Context, error) {
	p, _ := peer.FromContext(ctx)
	if p == nil {
		return nil, status.Error(codes.Unauthenticated, "")
	}
	a, ok := p.AuthInfo.(proved)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "")
	}
	if i.FullMethodName != pb.Relay_Check_FullMethodName || a.calls.Add(1) > 1 {
		a.c.Close()
		return nil, status.Error(codes.Unimplemented, "")
	}
	return ctx, nil
}

func newAsk(g *gate) *ask {
	a := &ask{g: g, own: key.NewNode(), queue: make(chan net.Conn)}
	ctx, cancel := context.WithCancel(context.Background())
	a.ctx = ctx
	a.rpc = grpc.NewServer(append(grpcwire.ServerOptions(askLimits(), proofCreds{a.admit, grpcwire.ServerFrames}), grpc.InTapHandle(oneQuestion))...)
	pb.RegisterRelayServer(a.rpc, service{})
	a.stop = func() { cancel(); a.rpc.Stop() }
	go a.rpc.Serve(grpcwire.Listener{Stop: cancel, Next: func() (net.Conn, error) {
		select {
		case c := <-a.queue:
			return c, nil
		case <-ctx.Done():
			return nil, net.ErrClosed
		}
	}})
	return a
}

// serve hands the connection over and returns when it has ended: the HTTP server
// closes it then.
func (a *ask) serve(c *tls.Conn) {
	ctx, cancel := context.WithTimeout(a.ctx, askTime)
	defer cancel()
	w := &asked{Conn: c, closed: cancel}
	select {
	case a.queue <- w:
		<-ctx.Done()
	case <-ctx.Done():
	}
}

// asked tells serve that gRPC closed the connection.
type asked struct {
	*tls.Conn
	closed func()
}

func (a *asked) Close() error { defer a.closed(); return a.Conn.Close() }

// admit is the relay's side of the proof. A key that is not admitted gets no byte
// after the challenge.
//
// spec: SPO-Xrelay-SEC-001, SPO-Xrelay-SEC-900
func (a *ask) admit(c *tls.Conn) error {
	pub := a.own.Public().Raw32()
	if err := grpcwire.WriteDelimited(c, "", &pb.Challenge{Key: pub[:]}); err != nil {
		return err
	}
	var p pb.Proof
	if err := grpcwire.ReadDelimited(c, maxHandshakeMessage, &p); err != nil {
		return err
	}
	if len(p.Key) != keySize {
		return errAsk
	}
	want, err := proofText(c)
	if err != nil {
		return err
	}
	k := key.NodePublicFromRaw32(mem.B(p.Key))
	if got, ok := a.own.OpenFrom(k, p.Box); !ok || subtle.ConstantTimeCompare(got, want) != 1 {
		return errAsk
	}
	if n := party.NodeKey(k.Raw32()); !a.g.admits(n) {
		a.g.refused(n)
		return errAsk
	}
	return grpcwire.WriteDelimited(c, "", &pb.Admitted{Served: true})
}

// prove is the client's side. relay.ErrNotAdmitted: the relay closed the connection in
// order after the proof.
func prove(c *tls.Conn, k key.NodePrivate) error {
	var ch pb.Challenge
	if err := grpcwire.ReadDelimited(c, maxHandshakeMessage, &ch); err != nil {
		return err
	}
	if len(ch.Key) != keySize {
		return grpcwire.ErrMessage
	}
	text, err := proofText(c)
	if err != nil {
		return err
	}
	pub := k.Public().Raw32()
	if err := grpcwire.WriteDelimited(c, "", &pb.Proof{Key: pub[:], Box: k.SealTo(key.NodePublicFromRaw32(mem.B(ch.Key)), text)}); err != nil {
		return err
	}
	var ok pb.Admitted
	switch err := grpcwire.ReadDelimited(c, maxHandshakeMessage, &ok); {
	case errors.Is(err, io.EOF):
		return relay.ErrNotAdmitted
	case err != nil:
		return err
	case !proto.Equal(&ok, &pb.Admitted{Served: true}):
		return grpcwire.ErrMessage
	}
	return nil
}

// Check asks the relay whether it admits a private tunnel key.
// relay.ErrNotAdmitted: it answered, and does not.
//
// It is a connection of its own: a tunnel that runs under the key is not disturbed. It
// goes straight to the relay, also where the environment names an HTTP proxy.
//
// spec: SPO-Xrelay-IF-004
func Check(ctx context.Context, a relay.Address, private func(use func([]byte) error) error) error {
	if err := tunnelenv.Prepare(); err != nil {
		return err
	}
	return private(func(raw []byte) error {
		if len(raw) != keySize {
			return errors.New("that is not a tunnel key")
		}
		err := check(ctx, a, key.NodePrivateFromRaw32(mem.B(raw)))
		switch {
		case err == nil, errors.Is(err, relay.ErrNotAdmitted):
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, errNoQuestions) || noProtocol(err):
			return fmt.Errorf("the relay at %s port %d runs an older version of spo, which cannot answer this: update it", a.Host, a.Port)
		}
		return fmt.Errorf("the relay at %s port %d cannot be reached, or is not the one its address names: %w", a.Host, a.Port, err)
	})
}

func check(ctx context.Context, a relay.Address, k key.NodePrivate) error {
	ctx, cancel := context.WithTimeout(ctx, askTime)
	defer cancel()
	d := &tls.Dialer{NetDialer: &net.Dialer{}, Config: pinned(a)}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.Host, strconv.Itoa(a.Port)))
	if err != nil {
		return err
	}
	c := raw.(*tls.Conn)
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	if c.ConnectionState().NegotiatedProtocol != askProto {
		return errNoQuestions
	}
	var refused atomic.Pointer[error] // the handshake may still run when a call gives up at ctx
	g, err := grpcwire.Client(c, grpcwire.DialOptions(askLimits(), proofCreds{func(c *tls.Conn) error {
		err := prove(c, k)
		if err != nil {
			refused.Store(&err)
		}
		return err
	}, grpcwire.ClientFrames})...)
	if err != nil {
		return err
	}
	_, err = pb.NewRelayClient(g).Check(ctx, &pb.CheckRequest{})
	g.Close()
	why := refused.Load()
	switch {
	case why != nil:
		return *why
	case err != nil:
		return errors.New("it admitted the key and did not answer the question")
	}
	return nil
}

// pinned is the TLS of a client: version 1.3, and the one certificate that the address
// names, for the host in it. No authority is asked.
//
// spec: SPO-Xrelay-SEC-002
func pinned(a relay.Address) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: a.Host, NextProtos: []string{askProto},
		InsecureSkipVerify: true, // the authorities only: VerifyConnection compares the certificate itself
		VerifyConnection: func(st tls.ConnectionState) error {
			if len(st.PeerCertificates) != 1 || sha256.Sum256(st.PeerCertificates[0].Raw) != a.Cert {
				return errors.New("its certificate is another one")
			}
			return st.PeerCertificates[0].VerifyHostname(a.Host)
		}}
}

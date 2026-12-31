package peerlink

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	grpcpeer "google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/peerlinkv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/streamport"
)

// serviceName is what a hello asks for: the package of the contract, its version
// included.
const serviceName = "spo.peerlink.v1"

// calls is how many calls a connection has: Deliver and Collect.
const calls = 2

// limits allow one stream more than there are calls: gRPC would refuse a third call
// by itself and go on, and here it reaches tapCall, which ends the connection.
func (c *Config) limits() grpcwire.Limits {
	return grpcwire.Limits{Message: party.MaxEnvelopeBytes, Streams: calls + 1, Handshake: c.HandshakeTimeout, Ping: c.PingEvery, Silence: c.Silence, Age: c.MaxAge}
}

// authInfo is the authenticated connection, which gRPC hands to each call on it.
type authInfo struct {
	credentials.CommonAuthInfo
	c *conn
}

func (authInfo) AuthType() string { return "spo-hello" }

func (c *conn) authInfo() authInfo {
	return authInfo{credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity}, c}
}

// helloCreds is the signed hello as gRPC's transport credentials. gRPC runs the
// handshake on the bare stream and makes the HTTP/2 connection only from what it
// returns, so that no call, and no HTTP/2 frame, is read from a peer that has not
// passed it.
//
// spec: SPO-Xpeerlink-SEC-902
type helloCreds struct {
	client func(context.Context) (*conn, error)
	server func(*inboundConn) error
}

func (h helloCreds) ClientHandshake(ctx context.Context, _ string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	if h.client == nil {
		return nil, nil, errors.New("peer link: these credentials are a listener's")
	}
	c, err := h.client(ctx)
	if err != nil {
		return nil, nil, err
	}
	return grpcwire.ClientFrames(raw, calls), c.authInfo(), nil
}

func (h helloCreds) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	in, ok := raw.(*inboundConn)
	if !ok || h.server == nil {
		return nil, nil, errors.New("peer link: a connection that did not come through the tunnel")
	}
	if err := h.server(in); err != nil {
		in.c.end(err)
		return nil, nil, err
	}
	return grpcwire.ServerFrames(raw, calls+1), in.c.authInfo(), nil
}

func (helloCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "spo-hello"}
}
func (h helloCreds) Clone() credentials.TransportCredentials { return h }
func (helloCreds) OverrideServerName(string) error           { return nil }

// ---- the listener's side -----------------------------------------------------------

// inboundConn is a connection that the tunnel accepted and the roster knows.
type inboundConn struct {
	*grpcwire.Conn
	c   *conn
	key party.NodeKey
}

func newServer(cfg *Config, hello func(*inboundConn) error) *grpc.Server {
	srv := grpc.NewServer(append(grpcwire.ServerOptions(cfg.limits(), helloCreds{server: hello}),
		grpc.InTapHandle(tapCall),
		grpc.StreamInterceptor(guard),
		grpc.UnaryInterceptor(func(ctx context.Context, _ any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
			return nil, refuse(ctx)
		}),
		grpc.UnknownServiceHandler(func(_ any, s grpc.ServerStream) error { return refuse(s.Context()) }))...)
	pb.RegisterPeerMailServer(srv, service{})
	return srv
}

func connOf(ctx context.Context) *conn {
	if p, ok := grpcpeer.FromContext(ctx); ok {
		if a, ok := p.AuthInfo.(authInfo); ok {
			return a.c
		}
	}
	return nil
}

// tapCall sees each call before gRPC makes anything for it. A connection has its two
// calls and no third, also when the first ones were reset: a peer cannot open and
// reset calls for ever.
//
// spec: SPO-Xpeerlink-SEC-903
func tapCall(ctx context.Context, i *tap.Info) (context.Context, error) {
	c := connOf(ctx)
	if c == nil {
		return nil, status.Error(codes.Unauthenticated, "")
	}
	known := i.FullMethodName == pb.PeerMail_Deliver_FullMethodName || i.FullMethodName == pb.PeerMail_Collect_FullMethodName
	if !known || c.opened.Add(1) > calls {
		return nil, refuse(ctx)
	}
	return ctx, nil
}

// refuse ends the connection of a call that is not one of the two.
func refuse(ctx context.Context) error {
	if c := connOf(ctx); c != nil {
		c.end(errProtocol)
	}
	return status.Error(codes.Unimplemented, "")
}

// guard is what every call passes: it is of an authenticated connection, it has a
// deadline, and that connection is still the one that the link keeps for its peer.
//
// spec: SPO-Xpeerlink-SEC-903
func guard(srv any, s grpc.ServerStream, _ *grpc.StreamServerInfo, next grpc.StreamHandler) error {
	c := connOf(s.Context())
	if c == nil {
		return status.Error(codes.Unauthenticated, "")
	}
	if _, ok := s.Context().Deadline(); !ok {
		return refuse(s.Context())
	}
	if !c.current() {
		return c.tooLate()
	}
	return next(srv, s)
}

// tooLate ends a call of a connection that is no longer the peer's: at once with it
// when it was given up, and in order when this side is leaving. An error would make the
// peer give up a connection on which an answer is still on its way.
func (c *conn) tooLate() error {
	c.waitBye()
	return nil
}

// current says whether this is the connection of an active party.
func (c *conn) current() bool {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	return !c.l.closed && c.l.peers[c.p.fp] == c.p && c.p.conn == c
}

type service struct {
	pb.UnimplementedPeerMailServer
}

func (service) Deliver(s grpc.BidiStreamingServer[pb.Envelope, pb.Receipt]) error {
	c := connOf(s.Context())
	if !c.attachIn(s) {
		return c.notAttached(s.Context())
	}
	if c.l.cfg.Activity {
		md, _ := metadata.FromIncomingContext(s.Context())
		if err := s.SendHeader(metadata.Pairs(activityHeader, "1")); err == nil {
			c.takes.Store(saysActivity(md))
		}
	}
	c.l.wg.Go(func() { read(c, s.Recv, c.takeEnvelope) })
	c.waitBye()
	c.imu.Lock() // no answer is being written when the call returns
	defer c.imu.Unlock()
	c.in = nil
	return nil
}

func (service) Collect(s grpc.BidiStreamingServer[pb.Receipt, pb.Envelope]) error {
	c := connOf(s.Context())
	if !c.attachOut(s) {
		return c.notAttached(s.Context())
	}
	c.l.wg.Go(func() { read(c, s.Recv, c.takeReceipt) })
	c.waitBye()
	c.omu.Lock()
	defer c.omu.Unlock()
	c.out = nil
	return nil
}

// notAttached ends a call that attach refused: the connection ended meanwhile, or the
// same call was made twice.
func (c *conn) notAttached(ctx context.Context) error {
	select {
	case <-c.done:
		return c.tooLate()
	default:
		return refuse(ctx)
	}
}

// waitBye keeps a call open until this side has nothing more to send.
func (c *conn) waitBye() {
	select {
	case <-c.bye:
	case <-c.w.Closed():
	}
}

// serve serves the listener until ctx ends (nil) or it fails for good.
func (l *Link) serve(ctx context.Context, ln Listener) error {
	in, stop := context.WithCancel(ctx)
	defer stop()
	srv := newServer(&l.cfg, func(c *inboundConn) error { return l.inbound(in, c) })
	sem := make(chan struct{}, maxHandshakes)
	err := srv.Serve(grpcwire.Listener{Stop: stop, Next: func() (net.Conn, error) { return l.next(in, ln, sem) }})
	stop()     // the handshakes that run
	srv.Stop() // and the connections: the engine goes
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// next is the next connection that may have a handshake. The rest is reset before a
// byte is read.
//
// spec: SPO-Xpeerlink-SEC-207
func (l *Link) next(ctx context.Context, ln Listener, sem chan struct{}) (net.Conn, error) {
	retry := 10 * time.Millisecond
	for {
		s, key, err := ln.Accept(ctx)
		switch {
		case ctx.Err() != nil:
			if err == nil {
				streamport.Abort(s)
			}
			return nil, ctx.Err()
		case errors.Is(err, streamport.ErrAcceptRetry):
			sleep(ctx, retry)
			retry = min(2*retry, time.Second)
			continue
		case err != nil:
			return nil, permanent{err}
		}
		retry = 10 * time.Millisecond
		p := l.admit(key)
		if p == nil {
			streamport.Abort(s)
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			l.handshakeEnded(p)
			streamport.Abort(s)
			continue
		}
		c := l.newConn(p, p.fp, s, func() { <-sem; l.handshakeEnded(p) })
		return &inboundConn{c.w, c, key}, nil
	}
}

// permanent hides a Temporary method from gRPC, which would call Accept for ever.
type permanent struct{ err error }

func (e permanent) Error() string { return e.err.Error() }
func (e permanent) Unwrap() error { return e.err }

// inbound runs the listener's side of the handshake (SPO-Xpeerlink-SEC-202): the
// dialler's Hello is checked before a byte is sent, and a refused one gets no
// answer.
func (l *Link) inbound(engine context.Context, in *inboundConn) error {
	c, p := in.c, in.c.p
	defer c.release()
	ctx, cancel := context.WithTimeout(p.ctx, l.cfg.HandshakeTimeout)
	defer cancel()
	defer context.AfterFunc(engine, cancel)()
	defer context.AfterFunc(ctx, func() { c.w.Abort(errGone) })() // stopped before cancel runs
	l.mu.Lock()
	own := l.listen
	l.mu.Unlock()
	env, err := grpcwire.ReadHello(c.w, serviceName)
	if err != nil {
		l.otherVersion(p, err)
		return err
	}
	id, err := l.cfg.Directory.VerifyHello(ctx, env, p.fp, party.LinkHello{Dial: in.key, Listen: own})
	if err != nil {
		return err
	}
	answer, _, err := l.cfg.Directory.Hello(ctx, p.fp, party.LinkHello{Listener: true, Dial: in.key, Listen: own, Answers: id})
	if err != nil {
		return err
	}
	// The connection is offered before the answer goes out, so that a dialler never
	// takes for live a connection this side turned down.
	if !l.offer(c) {
		return errors.New("another connection was kept")
	}
	if err := grpcwire.WriteHello(c.w, serviceName, answer); err != nil {
		return err
	}
	time.AfterFunc(l.cfg.HandshakeTimeout, func() {
		select {
		case <-c.ready:
		default:
			c.end(errNoCalls)
		}
	})
	return nil
}

// otherVersion tells the operator, once for each peer, that its program is another
// version: neither side can say it to the other.
//
// spec: SPO-Xpeerlink-IF-901
func (l *Link) otherVersion(p *peer, err error) {
	if !errors.Is(err, grpcwire.ErrOldPeer) && !errors.Is(err, grpcwire.ErrOtherService) {
		return
	}
	l.mu.Lock()
	told, name := p.told, p.info.Name
	p.told = true
	l.mu.Unlock()
	if !told {
		l.cfg.OnFault(fmt.Errorf("%s cannot connect: %w", name, err))
	}
}

// ---- the dialler's side --------------------------------------------------------------

// outbound dials and runs the dialler's side of the handshake. The connection it
// returns is the peer's; end gives up what gRPC holds for it.
func (l *Link) outbound(ctx context.Context, p *peer, info peerport.RosterPeer, self party.Fingerprint, d Dialer) (_ *conn, end func(), err error) {
	s, key, err := d.Dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	c := l.newConn(p, self, s, func() {})
	if key != info.Listen {
		err := errors.New("the tunnel leads to another node key")
		c.end(err)
		return nil, nil, err
	}
	hctx, cancel := context.WithTimeout(p.ctx, l.cfg.HandshakeTimeout)
	defer cancel()
	defer context.AfterFunc(hctx, func() { c.w.Abort(errors.New("the peer did not finish the handshake in time")) })()
	var refused error // what the handshake said; gRPC returns it as text
	hello := func(context.Context) (*conn, error) {
		refused = l.sayHello(hctx, c, info, party.LinkHello{Dial: d.NodeKey(), Listen: info.Listen})
		return c, refused
	}
	cc, err := grpcwire.Client(c.w, grpcwire.DialOptions(l.cfg.limits(), helloCreds{client: hello})...)
	if err != nil {
		c.end(err)
		return nil, nil, err
	}
	life, stop := context.WithTimeout(context.Background(), l.cfg.MaxAge)
	end = func() { stop(); cc.Close() }
	bad := func(err error) (*conn, func(), error) {
		c.end(err)
		end() // the handshake has ended when it returns
		if refused != nil {
			err = refused
		}
		return nil, nil, err
	}
	rpc := pb.NewPeerMailClient(cc)
	asks := life
	if l.cfg.Activity {
		asks = metadata.AppendToOutgoingContext(life, activityHeader, "1")
	}
	out, err := rpc.Deliver(asks)
	if err != nil {
		return bad(c.reason(err))
	}
	in, err := rpc.Collect(life)
	if err != nil {
		return bad(c.reason(err))
	}
	if !c.attachOut(out) || !c.attachIn(in) {
		return bad(c.reason(errGone))
	}
	if !l.offer(c) {
		return bad(errors.New("the peer's own connection was kept"))
	}
	if l.cfg.Activity {
		l.wg.Go(func() { // the headers come at once, or with the first receipt from a peer that has it off
			if md, err := out.Header(); err == nil {
				c.takes.Store(saysActivity(md))
			}
		})
	}
	l.wg.Go(func() { read(c, out.Recv, c.takeReceipt) })
	l.wg.Go(func() { read(c, in.Recv, c.takeEnvelope) })
	return c, end, nil
}

func (l *Link) sayHello(ctx context.Context, c *conn, info peerport.RosterPeer, h party.LinkHello) error {
	env, id, err := l.cfg.Directory.Hello(ctx, info.Party, h)
	if err != nil {
		return err
	}
	if err := grpcwire.WriteHello(c.w, serviceName, env); err != nil {
		return fmt.Errorf("saying hello: %w", err)
	}
	answer, err := grpcwire.ReadHello(c.w, serviceName)
	switch {
	case errors.Is(err, grpcwire.ErrOldPeer), errors.Is(err, grpcwire.ErrOtherService):
		return err
	case err != nil:
		return fmt.Errorf("no answer to the hello (does the peer have this device's card, is this device still enrolled there, and does the peer run this version of spo? One from before gRPC does not answer: update it): %w", err)
	}
	h.Listener, h.Answers = true, id
	_, err = l.cfg.Directory.VerifyHello(ctx, answer, info.Party, h)
	return err
}

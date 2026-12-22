package tailcat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	tc "github.com/tailscale/tailcat"
	"google.golang.org/grpc"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/coordinatorv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/tunnelenv"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// DefaultDERPMapURL is where the tunnel library reads its relay map from when
// [tailcat] derp_map_url is not set: a third party's host, named by the library.
const DefaultDERPMapURL = tc.DefaultDERPMapURL

// ClientConfig configures the signer side (SPO-Xparty-IF-006).
type ClientConfig struct {
	// Address is the coordinator's tailcat address from its Invite, as text
	// in a buffer (a Secret, SPO-Xparty-SEC-001). The client takes ownership.
	Address *secret.Buffer
	// NodeKey is this party's persistent node private key (32 bytes), whose
	// public half the coordinator enrolled. The client takes ownership.
	NodeKey *secret.Buffer
	// Coordinator is who the address leads to. Send accepts only this
	// recipient.
	Coordinator party.Fingerprint
	// Hello builds a fresh Hello for the coordinator: a new message id and a
	// five-minute expiry on every call. The client says one first on
	// EVERY connection, so no connection starts with an envelope
	// that is in the coordinator's replay log, and the coordinator learns
	// that this signer is connected (SPO-Xparty-INV-018, INV-021). The wiring
	// supplies it (multisig.Signer.NewHello): this adapter holds no identity
	// key. It is required.
	Hello func(ctx context.Context) ([]byte, error)
	// ExpectServerKey is the coordinator's node key from the same Invite. It
	// is required: NewClient refuses an address whose server key differs, so
	// a mismatched address and invite are caught before any dial, and refuses
	// to be built without one.
	ExpectServerKey *party.NodeKey
	// Port is the coordinator's served port; zero means DefaultPort.
	Port        uint16
	DERPMapURL  string
	DialTimeout time.Duration // zero: 20 s
	Limits      Limits        // idle timeout for writes; zero keeps the default
	Logf        func(format string, args ...any)
}

// Client is the signer side. It implements envelopeport.EnvelopeSender and
// envelopeport.EnvelopeReceiver over one connection to the coordinator, dialled on
// first use and again after it drops. Every connection begins with a fresh
// Hello that the client itself sends (ClientConfig.Hello): the coordinator
// closes a connection that begins with anything else.
type Client struct {
	cfg  ClientConfig
	idle time.Duration
	port uint16
	tc   *tc.Client

	inbox chan []byte
	done  chan struct{}
	once  sync.Once

	mu      sync.Mutex
	conn    *clientConn
	started bool // the tailcat client came up (first dial); DrainTCP panics before
}

var (
	_ envelopeport.EnvelopeSender   = (*Client)(nil)
	_ envelopeport.EnvelopeReceiver = (*Client)(nil)
)

// NewClient checks the configuration and builds the tailcat client. It does
// not dial.
func NewClient(cfg ClientConfig) (*Client, error) {
	// no tunnel library debug knob, and its global log goes nowhere (SPO-Xpeerlink-SEC-085)
	if err := tunnelenv.Prepare(); err != nil {
		return nil, fmt.Errorf("tailcat: %w", err)
	}
	if cfg.Hello == nil {
		return nil, errors.New("tailcat: a Hello builder is required: every connection starts with a fresh Hello")
	}
	if cfg.ExpectServerKey == nil || *cfg.ExpectServerKey == (party.NodeKey{}) {
		return nil, errors.New("tailcat: the coordinator's node key from the invitation is required")
	}
	var addr tc.Addr
	if err := cfg.Address.Use(func(b []byte) error { addr = tc.Addr(b); return nil }); err != nil {
		return nil, err
	}
	info, err := tc.ParseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("tailcat: bad address: %w", err)
	}
	if party.NodeKey(info.ServerPublic.Raw32()) != *cfg.ExpectServerKey {
		return nil, errors.New("tailcat: the address leads to a different node key than the invite named")
	}
	priv, err := nodePrivate(cfg.NodeKey)
	if err != nil {
		return nil, err
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 20 * time.Second
	}
	idle := DefaultLimits.Idle
	if cfg.Limits.Idle > 0 {
		idle = min(idle, cfg.Limits.Idle)
	}
	port := cfg.Port
	if port == 0 {
		port = DefaultPort
	}
	return &Client{cfg: cfg, idle: idle, port: port, inbox: make(chan []byte, MaxFramesPerConn), done: make(chan struct{}),
		tc: &tc.Client{Server: addr, Key: priv, Logf: logf, DERPMapURL: cfg.DERPMapURL}}, nil
}

// Transport is the client as the sending side of multisig: its kind is a
// network.
func (c *Client) Transport() envelopeport.Transport { return envelopeport.NetworkTransport(c) }

// PublicKey is the node public key the coordinator must have enrolled.
func (c *Client) PublicKey() party.NodeKey { return party.NodeKey(c.tc.PublicKey().Raw32()) }

// Connect dials the coordinator if there is no live connection. Send does
// this itself.
func (c *Client) Connect(ctx context.Context) error {
	_, err := c.connection(ctx)
	return err
}

// clientConn is one connection to the coordinator.
type clientConn struct {
	w    *grpcwire.Conn
	rpc  pb.CoordinatorClient
	stop func() // ends the calls and gives up what gRPC holds
	mu   sync.Mutex
	sent int // frames, the hello included
}

func (cc *clientConn) close() {
	cc.w.Close()
	cc.stop()
}

func (c *Client) connection(ctx context.Context) (*clientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return nil, envelopeport.ErrClosed
	default:
	}
	if c.conn != nil && c.conn.w.Cause() == nil {
		return c.conn, nil
	}
	dctx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()
	c.started = true
	nc, err := c.tc.DialTCPPort(dctx, c.port)
	if err != nil {
		return nil, fmt.Errorf("tailcat: dial: %w", err)
	}
	cc, err := c.open(dctx, nc)
	if err != nil {
		return nil, fmt.Errorf("tailcat: hello: %w", err)
	}
	c.conn = cc
	return cc, nil
}

// open says hello on nc and calls Collect. A fresh Hello is the first thing of every
// connection: a caller cannot skip it and cannot send anything before it, for the
// connection is not handed out until it is written. It returns when the coordinator
// has answered in HTTP/2, which it does only after it accepted the hello.
func (c *Client) open(ctx context.Context, nc net.Conn) (*clientConn, error) {
	w := grpcwire.NewConn(nc, 0, c.idle, nil)
	defer context.AfterFunc(ctx, func() { w.Abort(ctx.Err()) })()
	hello, err := c.cfg.Hello(ctx)
	if err == nil && (len(hello) == 0 || len(hello) > grpcwire.MaxHello) {
		err = envelopeport.ErrEnvelopeSize
	}
	if err == nil {
		err = grpcwire.WriteHello(w, serviceName, hello)
	}
	if err != nil {
		w.Abort(err)
		return nil, err
	}
	opts := grpcwire.DialOptions(wireLimits(Limits{Idle: c.idle}), creds{client: func() (*peerConn, error) { return &peerConn{w: w}, nil }})
	g, err := grpcwire.Client(w, opts...)
	if err != nil {
		w.Abort(err)
		return nil, err
	}
	// the coordinator ends the connection at its lifetime; this side does not wait for ever
	life, cancel := context.WithTimeout(context.Background(), MaxConnLifetime+c.idle)
	cc := &clientConn{w: w, rpc: pb.NewCoordinatorClient(g), sent: 1, stop: func() { cancel(); g.Close() }}
	in, err := cc.rpc.Collect(life, &pb.CollectRequest{})
	if err != nil {
		err = grpcwire.Reason(w, err)
		w.Abort(err)
		cc.stop()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("the coordinator did not accept it (is this device still enrolled there, and does it run this version of spo? One from before gRPC does not answer: update it): %w", err)
	}
	go c.read(cc, in)
	return cc, nil
}

func (c *Client) drop(cc *clientConn) {
	c.mu.Lock()
	if c.conn == cc {
		c.conn = nil
	}
	c.mu.Unlock()
	cc.close()
}

// read passes frames from the coordinator to Receive until the connection
// ends, which drops it so the next Send dials again.
func (c *Client) read(cc *clientConn, in grpc.ServerStreamingClient[pb.CollectResponse]) {
	defer c.drop(cc)
	for n := 0; n < MaxFramesPerConn; n++ {
		m, err := in.Recv()
		if err != nil || len(m.GetSealed()) == 0 {
			return
		}
		select {
		case c.inbox <- m.GetSealed():
		case <-c.done:
			return
		}
	}
}

// Send gives one envelope to the coordinator, dialling first if needed, and returns
// when its program has it. A failure drops the connection, so the next Send starts
// afresh; so does the last envelope that one connection may carry.
func (c *Client) Send(ctx context.Context, to party.Fingerprint, envelope []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(envelope) == 0 || len(envelope) > MaxFrame {
		return envelopeport.ErrEnvelopeSize
	}
	if to != c.cfg.Coordinator {
		return envelopeport.ErrNoRoute
	}
	cc, err := c.connection(ctx)
	if err != nil {
		return err
	}
	// one after another, so that they arrive in the order of the calls
	cc.mu.Lock()
	defer cc.mu.Unlock()
	// its writing and the coordinator's taking it have the idle time each
	sctx, cancel := context.WithTimeout(ctx, 2*c.idle)
	defer cancel()
	if _, err := cc.rpc.Submit(sctx, &pb.SubmitRequest{Sealed: envelope}); err != nil {
		err = grpcwire.Reason(cc.w, err)
		c.drop(cc)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("tailcat: sending: %w", err)
	}
	if cc.sent++; cc.sent >= MaxFramesPerConn {
		c.drop(cc)
	}
	return nil
}

// Receive returns the next frame from the coordinator, as a network delivery.
func (c *Client) Receive(ctx context.Context) (envelopeport.Received, error) {
	select {
	case env := <-c.inbox:
		return envelopeport.NetworkReceived(env), nil
	case <-ctx.Done():
		return envelopeport.Received{}, ctx.Err()
	case <-c.done:
		return envelopeport.Received{}, envelopeport.ErrClosed
	}
}

// Disconnect drops the connection to the coordinator. The next Send or Connect
// dials again, and the new connection opens with a fresh Hello. A caller does
// this when it knows the connection is no good; read does it itself when the
// coordinator closes it.
func (c *Client) Disconnect() {
	c.mu.Lock()
	cc := c.conn
	c.conn = nil
	c.mu.Unlock()
	if cc != nil {
		cc.close()
	}
}

// Close drops the connection, drains tailcat's TCP stack (bounded) and shuts
// it down.
func (c *Client) Close() error {
	var err error
	c.once.Do(func() {
		close(c.done)
		c.mu.Lock()
		cc, started := c.conn, c.started
		c.conn = nil
		c.mu.Unlock()
		if cc != nil {
			cc.close()
		}
		if started { // tailcat's DrainTCP dereferences state a first dial creates
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			c.tc.DrainTCP(ctx)
			cancel()
		}
		err = c.tc.Close()
		c.cfg.Address.Destroy()
		c.cfg.NodeKey.Destroy()
	})
	return err
}

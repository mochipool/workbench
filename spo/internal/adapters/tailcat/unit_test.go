package tailcat

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/coordinatorv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/h2raw"
)

// spec: SPO-Xparty-INV-019
func TestSpecLimits(t *testing.T) {
	if MaxFramesPerConn != 64 || IdleTimeout != 30*time.Second || MaxConns != 16 || MaxConnsPerKeyPerMinute != 6 {
		t.Fatal("limits differ from SPO-Xparty-INV-019")
	}
	if MaxFrame != 1<<20 || DefaultLimits != (Limits{64, 30 * time.Second, 16, 6, 2, 10 * time.Minute}) {
		t.Fatal("defaults")
	}
	// A caller can tighten, never loosen.
	s, err := NewServer(ServerConfig{Allowed: []party.NodeKey{{1}}, Admit: admitAll,
		Limits: Limits{MaxFrames: 1000, Idle: time.Hour, MaxConns: 1000, ConnsPerKeyPerMn: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	if s.lim != DefaultLimits {
		t.Fatalf("limits loosened: %+v", s.lim)
	}
}

func admitAll([]byte, party.NodeKey) (party.Fingerprint, error) { return party.Fingerprint{1}, nil }

// spec: SPO-Xparty-IF-005, SPO-Xparty-INV-018 (concern T2)
func TestEmptyAllowListRefused(t *testing.T) {
	for name, allowed := range map[string][]party.NodeKey{"nil": nil, "empty": {}} {
		if _, err := NewServer(ServerConfig{Allowed: allowed, Admit: admitAll}); !errors.Is(err, ErrEmptyAllowList) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := NewServer(ServerConfig{Allowed: []party.NodeKey{{}}, Admit: admitAll}); err == nil {
		t.Fatal("zero key accepted")
	}
	if _, err := NewServer(ServerConfig{Allowed: []party.NodeKey{{1}}}); err == nil {
		t.Fatal("no Admit accepted")
	}
}

// recConn counts what the server writes to its end of a pipe.
type recConn struct {
	net.Conn
	mu      sync.Mutex
	written int
}

func (r *recConn) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.written += len(b)
	r.mu.Unlock()
	return r.Conn.Write(b)
}

func (r *recConn) bytes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.written
}

type pipeHarness struct {
	s      *Server
	remote net.Conn
	srv    *recConn
	done   chan struct{}
}

var key1, key2 = party.NodeKey{1}, party.NodeKey{2}

func testServer(t *testing.T, cfg ServerConfig) *Server {
	t.Helper()
	if cfg.Allowed == nil {
		cfg.Allowed = []party.NodeKey{key1}
	}
	if cfg.Admit == nil {
		cfg.Admit = admitAll
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// dial runs s.serve on one end of a pipe as if node key peer had connected.
func dial(s *Server, peer party.NodeKey, known bool) *pipeHarness {
	a, b := net.Pipe()
	h := &pipeHarness{s: s, remote: b, srv: &recConn{Conn: a}, done: make(chan struct{})}
	go func() { s.serve(h.srv, peer, known); close(h.done) }()
	return h
}

func (h *pipeHarness) closed(t *testing.T) {
	t.Helper()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not close the connection")
	}
	h.remote.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := h.remote.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("read %d bytes after close, err %v", n, err)
	}
	if h.srv.bytes() != 0 {
		t.Fatalf("the server wrote %d bytes", h.srv.bytes())
	}
}

// sayHello begins the connection with a hello and no more. It may block: a server
// that refuses does not read.
func sayHello(c net.Conn, sealed []byte) error { return grpcwire.WriteHello(c, serviceName, sealed) }

// open is a client's whole connection on the other end of the pipe.
func (h *pipeHarness) open(t *testing.T, hello string) (*Client, *clientConn) {
	t.Helper()
	c := &Client{cfg: ClientConfig{Hello: func(context.Context) ([]byte, error) { return []byte(hello), nil }}, idle: 5 * time.Second,
		inbox: make(chan []byte, MaxFramesPerConn), done: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := c.open(ctx, h.remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cc.close)
	return c, cc
}

func (cc *clientConn) submit(b string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := cc.rpc.Submit(ctx, &pb.SubmitRequest{Sealed: []byte(b)})
	return err
}

func recvOne(t *testing.T, s *Server) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := s.Receive(ctx)
	if err != nil || got.Via() != envelopeport.ViaNetwork {
		t.Fatalf("Receive = %v, %v", got.Via(), err)
	}
	return got.Envelope
}

// An unenrolled node key gets nothing: no byte, no Admit call, no frame read.
// spec: SPO-Xparty-INV-018 (concern T2)
func TestUnenrolledKeyGetsNothing(t *testing.T) {
	called := false
	s := testServer(t, ServerConfig{Admit: func([]byte, party.NodeKey) (party.Fingerprint, error) { called = true; return party.Fingerprint{}, nil }})
	for name, tc := range map[string]struct {
		peer  party.NodeKey
		known bool
	}{"other key": {key2, true}, "no key at all": {party.NodeKey{}, false}, "enrolled but unknown to tailcat": {key1, false}} {
		h := dial(s, tc.peer, tc.known)
		go sayHello(h.remote, []byte("hello")) // may block: the server never reads
		h.closed(t)
		if called {
			t.Fatalf("%s: Admit was called", name)
		}
	}
	if st := s.Stats(); st.Accepted != 3 || st.Refused != 3 || st.Frames != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

// The first frame must be a valid envelope; otherwise nothing is written.
// spec: SPO-Xparty-INV-018
func TestFirstFrame(t *testing.T) {
	bad := errors.New("not an envelope from an enrolled party")
	s := testServer(t, ServerConfig{Allowed: []party.NodeKey{key1, key2}, Admit: func(e []byte, _ party.NodeKey) (party.Fingerprint, error) {
		if string(e) != "good" {
			return party.Fingerprint{}, bad
		}
		return party.Fingerprint{7}, nil
	}})
	// Garbage first frame.
	h := dial(s, key1, true)
	go sayHello(h.remote, []byte("garbage"))
	h.closed(t)
	// Bad lengths as the first thing on the wire.
	long := []byte("SPO-HELLO/1\n\xff\xff\xff\x7f")
	for _, hdr := range [][]byte{{0, 0, 0, 5, 1}, {0xff, 0xff, 0xff, 0xff}, []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), []byte("SPO-HELLO/2\n"), long} {
		h := dial(s, key2, true)
		go h.remote.Write(hdr)
		h.closed(t)
	}
	// A header and then silence, then EOF.
	h = dial(s, key1, true)
	h.remote.Close()
	<-h.done
	if h.srv.bytes() != 0 {
		t.Fatal("wrote to a peer that said nothing")
	}
	// A good first frame is delivered and the party becomes reachable.
	h = dial(s, key1, true)
	cl, cc := h.open(t, "good")
	if got := recvOne(t, s); string(got) != "good" {
		t.Fatalf("got %q", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(s.Peers()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if p := s.Peers(); len(p) != 1 || p[0] != (party.Fingerprint{7}) {
		t.Fatalf("peers = %v", p)
	}
	// Later frames are delivered without another Admit.
	var sent sync.WaitGroup // the end of the test closes the connection under a sender that waits for its answer
	sent.Add(2)
	go func() {
		defer sent.Done()
		if err := cc.submit("second"); err != nil {
			t.Error(err)
		}
	}()
	if got := recvOne(t, s); string(got) != "second" {
		t.Fatalf("got %q", got)
	}
	// And Send reaches that party, as a frame.
	go func() {
		defer sent.Done()
		if err := s.Send(context.Background(), party.Fingerprint{7}, []byte("reply")); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if got, err := cl.Receive(ctx); err != nil || string(got.Envelope) != "reply" {
		t.Fatalf("reply = %q, %v", got.Envelope, err)
	}
	sent.Wait()
	if err := s.Send(context.Background(), party.Fingerprint{8}, []byte("x")); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Fatalf("Send to nobody = %v", err)
	}
	h.remote.Close()
	<-h.done
	deadline = time.Now().Add(2 * time.Second)
	for len(s.Peers()) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(s.Peers()) != 0 {
		t.Fatal("closed connection still registered")
	}
}

// spec: SPO-Xparty-INV-019
func TestFrameLimit(t *testing.T) {
	s := testServer(t, ServerConfig{Limits: Limits{MaxFrames: 3}})
	h := dial(s, key1, true)
	go func() {
		_, cc := h.open(t, "\x01")
		for i := 1; i < 5; i++ {
			if cc.submit(string([]byte{byte(i + 1)})) != nil {
				return
			}
		}
	}()
	for i := 1; i <= 3; i++ {
		if got := recvOne(t, s); got[0] != byte(i) {
			t.Fatalf("frame %d = %v", i, got)
		}
	}
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("connection stayed open past the frame limit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if b, err := s.Receive(ctx); err == nil {
		t.Fatalf("a fourth frame was delivered: %v", b.Envelope)
	}
}

// spec: SPO-Xparty-INV-019
func TestIdleTimeout(t *testing.T) {
	s := testServer(t, ServerConfig{Limits: Limits{Idle: 80 * time.Millisecond}})
	// Silent from the start.
	h := dial(s, key1, true)
	start := time.Now()
	h.closed(t)
	if time.Since(start) > 3*time.Second {
		t.Fatal("slow close")
	}
	// Silent after a good frame.
	h = dial(s, key1, true)
	go sayHello(h.remote, []byte("x"))
	recvOne(t, s)
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle connection stayed open")
	}
	// A hello that stalls half way is cut too, and so is an envelope, whatever else
	// the peer sends to look alive.
	h = dial(s, key1, true)
	go h.remote.Write([]byte("SPO-HELLO/1\n\x0a12"))
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled hello stayed open")
	}
	h = dial(s, key1, true)
	go func() {
		sayHello(h.remote, []byte("x"))
		h.remote.Write(slices.Concat(h2raw.Preface(), h2raw.Call(1, pb.Coordinator_Submit_FullMethodName), h2raw.Prefixed(1, 0, 100, []byte("half"))))
		for {
			if _, err := h.remote.Write(h2raw.Frame(h2raw.Ping, 0, 0, make([]byte, 8))); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go io.Copy(io.Discard, h.remote)
	recvOne(t, s)
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("stalled frame stayed open")
	}
}

// spec: SPO-Xparty-INV-019
func TestConcurrentConnectionCap(t *testing.T) {
	s := testServer(t, ServerConfig{Limits: Limits{MaxConns: 2}, Allowed: []party.NodeKey{key1, key2, {3}, {4}}})
	h1 := dial(s, key1, true)
	h2 := dial(s, key2, true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := s.active
		s.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	h3 := dial(s, party.NodeKey{3}, true)
	h3.closed(t) // over the cap
	h1.remote.Close()
	<-h1.done
	h4 := dial(s, party.NodeKey{4}, true) // a slot is free again
	go sayHello(h4.remote, []byte("ok"))
	if got := recvOne(t, s); string(got) != "ok" {
		t.Fatal(got)
	}
	h2.remote.Close()
	h4.remote.Close()
}

// spec: SPO-Xparty-INV-019 (concern T7)
func TestPerKeyRate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := testServer(t, ServerConfig{Limits: Limits{ConnsPerKeyPerMn: 3}, Allowed: []party.NodeKey{key1, key2}})
	s.now = func() time.Time { return now }
	connect := func(k party.NodeKey) bool {
		h := dial(s, k, true)
		go sayHello(h.remote, []byte("x"))
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		_, err := s.Receive(ctx)
		h.remote.Close()
		<-h.done
		return err == nil
	}
	for i := 0; i < 3; i++ {
		if !connect(key1) {
			t.Fatalf("connection %d refused", i)
		}
	}
	if connect(key1) {
		t.Fatal("fourth connection within a minute accepted")
	}
	if !connect(key2) {
		t.Fatal("another key was limited by the first")
	}
	now = now.Add(61 * time.Second)
	if !connect(key1) {
		t.Fatal("still limited after a minute")
	}
}

// A key removed from the allow-list is refused at our listener.
func TestRevokedNodeKey(t *testing.T) {
	s := testServer(t, ServerConfig{})
	s.Revoke(key1)
	h := dial(s, key1, true)
	go sayHello(h.remote, []byte("x"))
	h.closed(t)
	s.Allow(key1)
	h = dial(s, key1, true)
	go sayHello(h.remote, []byte("x"))
	recvOne(t, s)
	h.remote.Close()
}

// The admission hook follows the list: tailcat admits everyone when the hook
// is nil, so the server always sets one, and it answers for the current list.
// The list is never empty, even when the last enrolled key is revoked.
func TestAdmissionHookFollowsTheAllowList(t *testing.T) {
	s := testServer(t, ServerConfig{})
	allowed := func(k party.NodeKey) bool { return s.admit.Contains(nodePublic(k)) }
	other := party.NodeKey{9}
	if !allowed(key1) || allowed(other) {
		t.Fatal("the hook does not answer for the configured list")
	}
	s.Allow(other)
	s.Revoke(key1)
	if !allowed(other) || allowed(key1) {
		t.Fatal("the hook does not follow Allow and Revoke")
	}
	s.Revoke(other)
	if s.admit.Empty() || allowed(other) || allowed(key1) {
		t.Fatal("after the last key is revoked the list is empty or admits it")
	}
}

// The allow-list is checked in the same critical section that reserves the
// connection, under the lock Revoke takes: a connection cannot be admitted
// once the key is revoked, and the key is admitted again after Allow.
// spec: SPO-Xparty-INV-005, SPO-Xparty-INV-018
func TestAdmitConnChecksTheAllowListUnderTheLock(t *testing.T) {
	s := testServer(t, ServerConfig{})
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	s.Revoke(key1)
	if s.admitConn(key1, a) {
		t.Fatal("a revoked key was admitted")
	}
	if len(s.byKey[key1]) != 0 || s.active != 0 {
		t.Fatalf("a refused connection holds a slot: %d live, %d active", len(s.byKey[key1]), s.active)
	}
	s.Allow(key1)
	if !s.admitConn(key1, a) {
		t.Fatal("an allowed key was refused")
	}
}

func TestServerCloseUnblocksReceiveAndConnections(t *testing.T) {
	s, err := NewServer(ServerConfig{Allowed: []party.NodeKey{key1}, Admit: admitAll})
	if err != nil {
		t.Fatal(err)
	}
	h := dial(s, key1, true) // silent connection, not yet registered
	errc := make(chan error, 1)
	go func() { _, err := s.Receive(context.Background()); errc <- err }()
	time.Sleep(50 * time.Millisecond)
	s.Close()
	if err := <-errc; !errors.Is(err, envelopeport.ErrClosed) {
		t.Fatalf("Receive = %v", err)
	}
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close left a connection open")
	}
}

// Admit is told which node key tailcat authenticated for the connection, so
// that it can bind the first frame's sender to it.
// spec: SPO-Xparty-INV-018
func TestAdmitReceivesThePeerKey(t *testing.T) {
	got := make(chan party.NodeKey, 1)
	s := testServer(t, ServerConfig{Allowed: []party.NodeKey{key1, key2}, Admit: func(_ []byte, peer party.NodeKey) (party.Fingerprint, error) {
		got <- peer
		return party.Fingerprint{9}, nil
	}})
	h := dial(s, key2, true)
	go sayHello(h.remote, []byte("x"))
	recvOne(t, s)
	if peer := <-got; peer != key2 {
		t.Fatalf("Admit saw peer %v", peer)
	}
	h.remote.Close()
}

// At most two live connections per node key; a connection that closes frees
// its place; another key is not affected.
// spec: SPO-Xparty-INV-022
func TestLiveConnectionsPerKey(t *testing.T) {
	s := testServer(t, ServerConfig{Allowed: []party.NodeKey{key1, key2}})
	waitLive := func(k party.NodeKey, n int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			s.mu.Lock()
			live := len(s.byKey[k])
			s.mu.Unlock()
			if live == n {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("key %v never had %d live connections", k, n)
	}
	h1, h2 := dial(s, key1, true), dial(s, key1, true)
	waitLive(key1, 2)
	h3 := dial(s, key1, true)
	h3.closed(t) // the key's third
	h4 := dial(s, key2, true)
	go sayHello(h4.remote, []byte("ok"))
	recvOne(t, s)
	h1.remote.Close()
	<-h1.done
	waitLive(key1, 1)
	h5 := dial(s, key1, true)
	waitLive(key1, 2)
	h2.remote.Close()
	h4.remote.Close()
	h5.remote.Close()
}

// A connection is closed at its hard lifetime although it keeps talking.
// spec: SPO-Xparty-INV-022
func TestConnectionLifetime(t *testing.T) {
	s := testServer(t, ServerConfig{Limits: Limits{Lifetime: 300 * time.Millisecond}})
	h := dial(s, key1, true)
	stop := make(chan struct{})
	go func() {
		_, cc := h.open(t, "x")
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				cc.submit("x")
			}
		}
	}()
	defer close(stop)
	go func() { // drain
		for {
			if _, err := s.Receive(context.Background()); err != nil {
				return
			}
		}
	}()
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("a busy connection outlived its lifetime")
	}
}

// Revoke closes the live connections of the key, at once.
// spec: SPO-Xparty-INV-022, SPO-Xparty-INV-005
func TestRevokeClosesLiveConnections(t *testing.T) {
	s := testServer(t, ServerConfig{Allowed: []party.NodeKey{key1, key2}})
	h := dial(s, key1, true)
	other := dial(s, key2, true)
	go sayHello(h.remote, []byte("x"))
	recvOne(t, s)
	s.Revoke(key1)
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatal("a revoked key's connection stayed open")
	}
	go sayHello(other.remote, []byte("y"))
	recvOne(t, s) // another key is untouched
	other.remote.Close()
}

// The transports carry their own kind.
// spec: SPO-Xparty-PRE-004, SPO-Xparty-INV-024
func TestTransportsStateTheirKind(t *testing.T) {
	s := testServer(t, ServerConfig{})
	if s.Transport().Kind() != envelopeport.ViaNetwork || s.Transport().Sender() == nil {
		t.Fatal("the server is not a network transport")
	}
	c := &Client{}
	if c.Transport().Kind() != envelopeport.ViaNetwork {
		t.Fatal("the client is not a network transport")
	}
}

// Whatever the contract does not have ends the connection, after a good hello too.
//
// spec: SPO-Xparty-INV-019, SPO-Xpeerlink-SEC-903, SPO-Xpeerlink-SEC-905, SPO-Xpeerlink-SEC-906
func TestWhatTheContractDoesNotHaveEndsTheConnection(t *testing.T) {
	submit := pb.Coordinator_Submit_FullMethodName
	sealed := func(n int) []byte { b, _ := proto.Marshal(&pb.SubmitRequest{Sealed: make([]byte, n)}); return b }
	var resets []byte
	for i := range uint32(100) {
		resets = slices.Concat(resets, h2raw.Call(2*i+1, submit), h2raw.Frame(h2raw.RST, 0, 2*i+1, []byte{0, 0, 0, 8}))
	}
	collect := func(id uint32) []byte {
		return slices.Concat(h2raw.Call(id, pb.Coordinator_Collect_FullMethodName), h2raw.Message(id, nil), h2raw.Frame(h2raw.Data, h2raw.EndStream, id, nil))
	}
	for name, sent := range map[string][]byte{
		"another service":        h2raw.Call(1, "/spo.peerlink.v1.PeerMail/Deliver"),
		"an unknown method":      h2raw.Call(1, "/spo.coordinator.v1.Coordinator/Stop"),
		"reflection":             h2raw.Call(1, "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"),
		"no deadline":            append(h2raw.Call(1, submit, "grpc-timeout", ""), h2raw.Message(1, sealed(1))...),
		"an empty envelope":      append(h2raw.Call(1, submit), h2raw.Message(1, nil)...),
		"a second Collect":       append(collect(1), collect(3)...),
		"calls opened and reset": resets,
		"no HTTP/2":              []byte(strings.Repeat("GET / HTTP/1.1\r\n\r\n", 10)),
	} {
		t.Run(name, func(t *testing.T) {
			s := testServer(t, ServerConfig{})
			h := dial(s, key1, true)
			go io.Copy(io.Discard, h.remote)
			go func() {
				sayHello(h.remote, []byte("hello"))
				h.remote.Write(append(h2raw.Preface(), sent...))
				if strings.HasPrefix(name, "an empty") || strings.HasPrefix(name, "no deadline") {
					h.remote.Write(h2raw.Frame(h2raw.Data, h2raw.EndStream, 1, nil))
				}
			}()
			recvOne(t, s)
			select {
			case <-h.done:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection is still open")
			}
			if st := s.Stats(); st.Frames != 1 {
				t.Errorf("%d frames were passed on", st.Frames)
			}
		})
	}
}

// An envelope over the limit is refused by its length, and is not passed on.
//
// spec: SPO-Xpeerlink-SEC-905
func TestAnEnvelopeOverTheLimitIsNotTaken(t *testing.T) {
	s := testServer(t, ServerConfig{})
	h := dial(s, key1, true)
	go func() {
		sayHello(h.remote, []byte("hello"))
		h.remote.Write(slices.Concat(h2raw.Preface(), h2raw.Call(1, pb.Coordinator_Submit_FullMethodName), h2raw.Prefixed(1, 0, 1<<32-1, nil)))
	}()
	recvOne(t, s)
	for {
		typ, flags, id, _, err := h2raw.Read(h.remote)
		if err != nil {
			t.Fatal(err)
		}
		if typ == h2raw.Headers && id == 1 && flags&h2raw.EndStream != 0 {
			break // refused without a byte of it
		}
	}
	if st := s.Stats(); st.Frames != 1 {
		t.Errorf("%d frames were passed on", st.Frames)
	}
	h.remote.Close()
}

// A peer of another version is told of once; the client says that its coordinator may
// be old.
//
// spec: SPO-Xpeerlink-IF-901
func TestAnotherVersionIsSaid(t *testing.T) {
	faults := make(chan error, 4)
	s := testServer(t, ServerConfig{Fault: func(err error) { faults <- err }})
	for range 2 {
		h := dial(s, key1, true)
		go h.remote.Write([]byte{0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'})
		h.closed(t)
	}
	if err := <-faults; !errors.Is(err, grpcwire.ErrOldPeer) || len(faults) != 0 {
		t.Errorf("%v, and %d more", err, len(faults))
	}
	a, b := net.Pipe()
	go func() { b.Read(make([]byte, 4)); b.Close() }() // reads a length that is too big, and closes
	c := &Client{cfg: ClientConfig{Hello: stubHelloFn}, idle: time.Second}
	if _, err := c.open(context.Background(), a); err == nil {
		t.Error("connected to an old coordinator")
	}
}

// One connection carries at most its number of envelopes, and the client goes on over
// another before the server would refuse.
//
// spec: SPO-Xparty-INV-019
func TestTheClientCountsWhatOneConnectionCarries(t *testing.T) {
	s := testServer(t, ServerConfig{})
	h := dial(s, key1, true)
	c, cc := h.open(t, "hello")
	c.conn, c.cfg.Coordinator = cc, party.Fingerprint{9}
	for i := 1; i < MaxFramesPerConn; i++ {
		if err := c.Send(context.Background(), party.Fingerprint{9}, []byte("x")); err != nil {
			t.Fatalf("envelope %d: %v", i, err)
		}
		recvOne(t, s)
	}
	if c.conn != nil {
		t.Error("the connection is used further")
	}
	<-h.done
}

// A signer that says hello and never collects has no route, and does not hold the
// program for the idle time.
//
// spec: SPO-Xparty-INV-019
func TestASignerThatDoesNotCollectHoldsNobody(t *testing.T) {
	s := testServer(t, ServerConfig{Admit: func([]byte, party.NodeKey) (party.Fingerprint, error) { return party.Fingerprint{7}, nil }})
	h := dial(s, key1, true)
	go sayHello(h.remote, []byte("hello"))
	recvOne(t, s)
	start := time.Now()
	if err := s.Send(context.Background(), party.Fingerprint{7}, []byte("x")); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Errorf("%v", err)
	}
	if took := time.Since(start); took > 3*collectWait {
		t.Errorf("Send took %s", took)
	}
	h.remote.Close()
}

// A connection that ended while Admit was asked is not the party's: it does not end
// the newer one, and it is not kept.
//
// spec: SPO-Xparty-INV-022
func TestAConnectionThatEndedDuringItsHelloReplacesNothing(t *testing.T) {
	asked, answer := make(chan struct{}), make(chan struct{})
	s := testServer(t, ServerConfig{Limits: Limits{Lifetime: 2 * time.Second}, Admit: func(e []byte, _ party.NodeKey) (party.Fingerprint, error) {
		if string(e) == "slow" {
			close(asked)
			<-answer
		}
		return party.Fingerprint{7}, nil
	}})
	old := dial(s, key1, true)
	go sayHello(old.remote, []byte("slow"))
	<-asked
	<-old.done // its lifetime is over, and Admit still runs
	fresh := dial(s, key1, true)
	_, cc := fresh.open(t, "good")
	recvOne(t, s)
	close(answer)
	time.Sleep(100 * time.Millisecond)
	go cc.submit("still here")
	if got := recvOne(t, s); string(got) != "still here" {
		t.Errorf("got %q", got)
	}
	fresh.remote.Close()
	<-fresh.done
	if p := s.Peers(); len(p) != 0 {
		t.Errorf("peers = %v", p)
	}
}

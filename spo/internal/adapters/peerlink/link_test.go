package peerlink

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	domain "github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport/peerporttest"
	"github.com/mochipool/workbench/spo/test/fakenet"
)

// world is a set of devices on one fake tunnel. A device's listen node is its
// name; its dial node for another device is "name>other".
type world struct {
	t   *testing.T
	net *fakenet.Net
	mu  sync.Mutex
	ids byte
}

func newWorld(t *testing.T) *world {
	fakenet.CheckLeaks(t)
	return &world{t: t, net: fakenet.New()}
}

// device is a Directory and a Tunnel.
type device struct {
	w    *world
	name string
	fp   party.Fingerprint

	mu      sync.Mutex
	peers   map[string]party.Fingerprint
	noAddr  map[string]bool
	noCard  map[string]bool
	forge   func(*party.LinkHello) // spoils this device's own Hellos
	seen    map[party.MessageID]bool
	live    map[party.NodeKey]int
	most    int // the most engines ever live under one key
	refused int
	listens [][]party.NodeKey // every access list an engine ever had
	stuck   error
	dials   int
}

func (w *world) device(name string, fp byte, peers map[string]party.Fingerprint) *device {
	return &device{w: w, name: name, fp: party.Fingerprint{fp}, peers: peers, noAddr: map[string]bool{}, noCard: map[string]bool{}, seen: map[party.MessageID]bool{}, live: map[party.NodeKey]int{}}
}

func (d *device) Roster(context.Context) (peerport.Roster, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := peerport.Roster{Self: d.fp, Listen: d.w.net.Node(d.name).Key}
	for n, fp := range d.peers {
		p := peerport.RosterPeer{Party: fp, Name: n, Listen: d.w.net.Node(n).Key, HasAddress: !d.noAddr[n]}
		if !d.noCard[n] {
			p.Dial = d.w.net.Node(n + ">" + d.name).Key
		}
		r.Peers = append(r.Peers, p)
	}
	return r, nil
}

// helloLen is the length every fake Hello is padded to.
const helloLen = 2000

type fakeHello struct {
	From, To party.Fingerprint
	ID       party.MessageID
	H        party.LinkHello
}

func (d *device) Hello(_ context.Context, to party.Fingerprint, h party.LinkHello) ([]byte, party.MessageID, error) {
	d.w.mu.Lock()
	d.w.ids++
	id := party.MessageID{d.w.ids}
	d.w.mu.Unlock()
	d.mu.Lock()
	if d.forge != nil {
		d.forge(&h)
	}
	d.mu.Unlock()
	b, err := json.Marshal(fakeHello{d.fp, to, id, h})
	return append(b, bytes.Repeat([]byte(" "), helloLen-len(b))...), id, err
}

func (d *device) VerifyHello(_ context.Context, env []byte, from party.Fingerprint, want party.LinkHello) (party.MessageID, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var h fakeHello
	if json.Unmarshal(env, &h) != nil || h.From != from || h.To != d.fp || h.H != want || d.seen[h.ID] {
		d.refused++
		return party.MessageID{}, errors.New("refused")
	}
	d.seen[h.ID] = true
	return h.ID, nil
}

func (d *device) up(k party.NodeKey, by int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.live[k] += by
	d.most = max(d.most, d.live[k])
}

type fakeListener struct {
	*fakenet.Listener
	d *device
	k party.NodeKey
}

func (l fakeListener) SetAllowed(ks []party.NodeKey) error {
	l.d.mu.Lock()
	l.d.listens = append(l.d.listens, ks)
	l.d.mu.Unlock()
	l.Listener.SetAllowed(ks)
	return nil
}

func (l fakeListener) CloseWithin(time.Duration) error {
	l.Close()
	l.d.up(l.k, -1)
	return nil
}

func (d *device) Listen(_ context.Context, allowed []party.NodeKey) (Listener, error) {
	n := d.w.net.Node(d.name)
	l, err := d.w.net.Listen(n, allowed)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.listens = append(d.listens, allowed)
	d.mu.Unlock()
	d.up(n.Key, 1)
	return fakeListener{l, d, n.Key}, nil
}

type fakeDialer struct {
	*fakenet.Dialer
	d *device
	k party.NodeKey
}

func (f fakeDialer) NodeKey() party.NodeKey { return f.k }
func (f fakeDialer) CloseWithin(time.Duration) error {
	f.d.mu.Lock()
	err := f.d.stuck
	f.d.mu.Unlock()
	if err == nil {
		f.d.up(f.k, -1)
	}
	return err
}

func (d *device) Dialer(_ context.Context, to peerport.RosterPeer) (Dialer, error) {
	n := d.w.net.Node(d.name + ">" + to.Name)
	d.up(n.Key, 1)
	d.mu.Lock()
	d.dials++
	d.mu.Unlock()
	return fakeDialer{d.w.net.Dialer(n, d.w.net.Node(to.Name)), d, n.Key}, nil
}

func (d *device) start(change func(*Config)) *Link {
	d.w.t.Helper()
	cfg := Config{Directory: d, Tunnel: d, Timing: domain.Timing{Grace: 200 * time.Millisecond, BackoffBase: 10 * time.Millisecond, BackoffMax: 50 * time.Millisecond, Settled: time.Second},
		DialTimeout: 5 * time.Second, HandshakeTimeout: 5 * time.Second, RefreshEvery: time.Hour}
	if change != nil {
		change(&cfg)
	}
	l, err := Start(context.Background(), cfg)
	if err != nil {
		d.w.t.Fatal(err)
	}
	return l
}

func ctx30(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

func (w *world) two() (a, b *device) {
	return w.device("alice", 1, map[string]party.Fingerprint{"bob": {2}}), w.device("bob", 2, map[string]party.Fingerprint{"alice": {1}})
}

func closeAll(t *testing.T, ls ...*Link) {
	t.Helper()
	for _, l := range ls {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}
}

// spec: SPO-Xpeerlink-IF-201, SPO-Xpeerlink-OUT-202
func TestContractOverTheFakeTunnel(t *testing.T) {
	peerporttest.Run(t, func(t *testing.T) peerporttest.Pair {
		a, b := newWorld(t).two()
		return peerporttest.Pair{A: a.start(nil), B: b.start(nil), FpA: a.fp, FpB: b.fp}
	})
}

// Both sides dial at the same moment, again and again; every time the pair ends
// with one connection that works, and no key is ever live in two engines.
//
// spec: SPO-Xpeerlink-INV-202, SPO-Xpeerlink-INV-203
func TestBothDialAtOnceAndOneConnectionIsKept(t *testing.T) {
	for range 20 {
		w := newWorld(t)
		a, b := w.two()
		ab := func(c *Config) { c.Timing.Grace = 0 }
		la, lb := a.start(ab), b.start(ab)
		ctx := ctx30(t)
		if err := errors.Join(la.Connect(ctx, b.fp), lb.Connect(ctx, a.fp)); err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				d, err := lb.Receive(ctx)
				if err != nil {
					return
				}
				d.Ack()
			}
		}()
		for la.Send(ctx, b.fp, []byte("x")) != nil {
			if err := la.Connect(ctx, b.fp); err != nil {
				t.Fatal(err)
			}
		}
		closeAll(t, la, lb)
		if a.most > 1 || b.most > 1 {
			t.Fatalf("a node key was live in %d and %d engines at once", a.most, b.most)
		}
	}
}

// Only one side can reach the other: whichever it is, the pair connects.
//
// spec: SPO-Xpeerlink-INV-201
func TestOneAddressIsEnough(t *testing.T) {
	for _, without := range []string{"alice", "bob"} {
		w := newWorld(t)
		a, b := w.two()
		if without == "alice" {
			a.noAddr["bob"] = true
		} else {
			b.noAddr["alice"] = true
		}
		la, lb := a.start(nil), b.start(nil)
		if err := errors.Join(la.Connect(ctx30(t), b.fp), lb.Connect(ctx30(t), a.fp)); err != nil {
			t.Errorf("%s has no address of the other: %v", without, err)
		}
		closeAll(t, la, lb)
	}
}

// spec: SPO-Xpeerlink-SEC-203
func TestNoListenerWithNobodyToAdmitAndNoCardIsSaid(t *testing.T) {
	w := newWorld(t)
	a := w.device("alice", 1, map[string]party.Fingerprint{"bob": {2}})
	a.noCard["bob"], a.noAddr["bob"] = true, true
	l := a.start(nil)
	if err := l.Connect(ctx30(t), party.Fingerprint{2}); !errors.Is(err, peerport.ErrNoCard) {
		t.Error(err)
	}
	a.mu.Lock()
	delete(a.noCard, "bob")
	a.mu.Unlock()
	if err := l.Refresh(context.Background()); err != nil { // the card arrived
		t.Fatal(err)
	}
	eventually(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.listens) == 1 })
	a.mu.Lock()
	delete(a.peers, "bob") // revoked: nobody is left
	a.mu.Unlock()
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.live[w.net.Node("alice").Key] == 0 })
	closeAll(t, l)
	for _, ks := range a.listens {
		if len(ks) == 0 {
			t.Error("an engine had an empty access list")
		}
	}
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it did not happen")
		}
	}
}

// A peer that is revoked is cut off by the time Refresh returns, its waiting
// envelopes are not delivered, and it does not get back in.
//
// spec: SPO-Xpeerlink-SEC-204
func TestRevocationCutsTheConnection(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	la, lb := a.start(nil), b.start(nil)
	ctx := ctx30(t)
	if err := errors.Join(la.Connect(ctx, b.fp), lb.Connect(ctx, a.fp)); err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	go func() { sent <- lb.Send(ctx, a.fp, []byte("late")) }()
	eventually(t, func() bool { la.mu.Lock(); defer la.mu.Unlock(); return len(la.queue) == 1 })
	a.mu.Lock()
	delete(a.peers, "bob")
	a.mu.Unlock()
	if err := la.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; !errors.Is(err, peerport.ErrNotAcknowledged) {
		t.Error(err)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if d, err := la.Receive(short); err == nil {
		t.Errorf("an envelope of the revoked party was delivered: %q", d.Received.Envelope)
	}
	if err := la.Send(ctx, b.fp, []byte("x")); !errors.Is(err, ports.ErrNoRoute) {
		t.Error(err)
	}
	if lb.Presence().Peers[0].State.Online {
		t.Error("the revoked party is connected")
	}
	closeAll(t, la, lb)
}

// A Hello that names another tunnel, the wrong side or another question is
// refused, and the peer never comes online on either side.
//
// spec: SPO-Xpeerlink-SEC-202
func TestAWrongHelloIsRefused(t *testing.T) {
	for name, forge := range map[string]func(*party.LinkHello){
		"other dial key":   func(h *party.LinkHello) { h.Dial = party.NodeKey{9} },
		"other listen key": func(h *party.LinkHello) { h.Listen = party.NodeKey{9} },
		"the wrong side":   func(h *party.LinkHello) { h.Listener = !h.Listener },
		"other question":   func(h *party.LinkHello) { h.Answers[5] ^= 1 },
	} {
		for _, liar := range []string{"the dialler", "the listener"} {
			w := newWorld(t)
			a, b := w.two()
			b.noAddr["alice"] = true // alice dials
			if liar == "the dialler" {
				a.forge = forge
			} else {
				b.forge = forge
			}
			la, lb := a.start(nil), b.start(nil)
			honest := b
			if liar == "the listener" {
				honest = a
			}
			eventually(t, func() bool { honest.mu.Lock(); defer honest.mu.Unlock(); return honest.refused > 0 })
			hl := map[*device]*Link{a: la, b: lb}[honest]
			if hl.Presence().Peers[0].State.Online {
				t.Errorf("%s lies about %s and is online", liar, name)
			}
			closeAll(t, la, lb)
		}
	}
}

func (d *device) listening(t *testing.T) {
	t.Helper()
	eventually(t, func() bool { d.mu.Lock(); defer d.mu.Unlock(); return len(d.listens) > 0 })
}

// raw is a hand-driven client that passed the handshake.
func (d *device) raw(t *testing.T, to *device) io.ReadWriteCloser {
	t.Helper()
	n := d.w.net.Node(d.name + ">" + to.name)
	s, _, err := d.w.net.Dialer(n, d.w.net.Node(to.name)).Dial(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	env, _, _ := d.Hello(nil, to.fp, party.LinkHello{Dial: n.Key, Listen: d.w.net.Node(to.name).Key})
	if err := writeFrame(s, frameHello, env, time.Second, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readFrame(s, onlyHello); err != nil {
		t.Fatal(err)
	}
	return s
}

// Every length is checked against its frame type before it is allocated, and
// whatever breaks the protocol ends the connection.
//
// spec: SPO-Xpeerlink-SEC-205
func TestProtocolViolationsEndTheConnection(t *testing.T) {
	frame := func(typ byte, n uint32, b []byte) []byte {
		return append(binary.BigEndian.AppendUint32([]byte{typ}, n), b...)
	}
	flood := []byte{}
	for i := range window + 1 {
		flood = append(flood, frame(frameEnvelope, 1, []byte{byte(i)})...)
	}
	for name, sent := range map[string][]byte{
		"an envelope over the limit": frame(frameEnvelope, party.MaxEnvelopeBytes+1, nil),
		"a length of 4 GiB":          frame(frameEnvelope, 1<<32-1, nil),
		"an empty envelope":          frame(frameEnvelope, 0, nil),
		"a second hello":             frame(frameHello, 1, []byte{0}),
		"an unknown type":            frame(77, 0, nil),
		"a ping with a payload":      frame(framePing, 1, []byte{0}),
		"a short ack":                frame(frameAck, 31, make([]byte, 31)),
		"an ack of nothing":          frame(frameAck, 32, make([]byte, 32)),
		"more than the window":       flood,
		"one envelope twice":         append(frame(frameEnvelope, 1, []byte{1}), frame(frameEnvelope, 1, []byte{1})...),
	} {
		w := newWorld(t)
		a, b := w.two()
		b.noAddr["alice"] = true
		lb := b.start(nil)
		b.listening(t)
		s := a.raw(t, b)
		pr := lb.Presence()
		s.Write(sent)
		for pr.Peers[0].State.Online {
			var err error
			if pr, err = lb.WaitPresence(ctx30(t), pr.Version); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		s.Close()
		closeAll(t, lb)
	}
}

// spec: SPO-Xpeerlink-SEC-205
func TestHandshakesOfOnePeerAreLimited(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	a.forge = func(h *party.LinkHello) { h.Dial = party.NodeKey{9} }
	la, lb := a.start(nil), b.start(nil)
	eventually(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.dials > 3*helloBurst })
	closeAll(t, la, lb)
	if b.refused > helloBurst+3 {
		t.Errorf("%d handshakes were checked", b.refused)
	}
}

// A connection that falls silent is dead: both sides say so, and the primary
// dials again.
//
// spec: SPO-Xpeerlink-OUT-204
func TestASilentConnectionIsReplaced(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	quick := func(c *Config) { c.PingEvery, c.Silence = 50*time.Millisecond, 400*time.Millisecond }
	stalled := &stallFirst{device: a}
	lb := b.start(quick)
	b.listening(t)
	la := a.start(func(c *Config) { quick(c); c.Tunnel = stalled })
	ctx := ctx30(t)
	if err := la.Connect(ctx, b.fp); err != nil {
		t.Fatal(err)
	}
	pr := la.Presence()
	first := pr.Peers[0].Session
	for !pr.Peers[0].State.Online || pr.Peers[0].Session == first {
		var err error
		if pr, err = la.WaitPresence(ctx, pr.Version); err != nil {
			t.Fatal(err)
		}
	}
	closeAll(t, la, lb)
}

// stallFirst makes the first connection go silent a little after the handshake.
type stallFirst struct {
	*device
	once sync.Once
}

func (s *stallFirst) Dialer(ctx context.Context, to peerport.RosterPeer) (Dialer, error) {
	d, err := s.device.Dialer(ctx, to)
	s.once.Do(func() {
		d.(fakeDialer).Plan(fakenet.Fault{StallServerToClient: fakenet.Int64(headerLen + helloLen + 20), StallClientToServer: fakenet.Int64(headerLen + helloLen + 20)})
	})
	return d, err
}

// An engine that does not stop is reported at once and by Close, and its peer is
// not dialled again: the key may still be live.
//
// spec: SPO-Xpeerlink-OUT-203, SPO-Xpeerlink-INV-203
func TestAStuckTunnelIsReportedAndItsKeyNotUsedAgain(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	a.stuck = errors.New("the engine is stuck")
	faults := make(chan error, 8)
	lb := b.start(nil)
	b.listening(t)
	la := a.start(func(c *Config) { c.OnFault = func(err error) { faults <- err } })
	if err := la.Connect(ctx30(t), b.fp); err != nil {
		t.Fatal(err)
	}
	closeAll(t, lb) // ends the connection
	if err := <-faults; !errors.Is(err, peerport.ErrTunnelStuck) {
		t.Error(err)
	}
	time.Sleep(300 * time.Millisecond)
	if a.dials != 1 || a.most != 1 {
		t.Errorf("%d dials, %d engines under one key", a.dials, a.most)
	}
	if err := la.Close(); !errors.Is(err, peerport.ErrTunnelStuck) {
		t.Errorf("Close: %v", err)
	}
}

// tunnelWithout is a tunnel whose listening engine does not start while down is set.
type tunnelWithout struct {
	*device
	down  *atomic.Bool
	tries *atomic.Int32
}

func (n tunnelWithout) Listen(ctx context.Context, allowed []party.NodeKey) (Listener, error) {
	if n.down.Load() {
		n.tries.Add(1)
		return nil, errors.New("the relay is another one")
	}
	return n.device.Listen(ctx, allowed)
}

// A listener that cannot start is tried again and again, and the reason is told
// once: the log of a service is not filled with it.
//
// spec: SPO-Xpeerlink-OUT-210
func TestALastingFaultOfTheListenerIsToldOnce(t *testing.T) {
	w := newWorld(t)
	a, _ := w.two()
	var down atomic.Bool
	var tries, told atomic.Int32
	down.Store(true)
	l := a.start(func(c *Config) {
		c.Tunnel = tunnelWithout{a, &down, &tries}
		c.OnFault = func(err error) {
			if strings.Contains(err.Error(), "another one") {
				told.Add(1)
			}
		}
	})
	for end := time.Now().Add(20 * time.Second); tries.Load() < 5 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if tries.Load() < 5 || told.Load() != 1 {
		t.Errorf("told %d times in %d tries", told.Load(), tries.Load())
	}
	down.Store(false)
	a.listening(t)
	closeAll(t, l)
}

// drip reads one byte at a time, so that every chunk makes progress and no chunk's
// deadline passes.
func drip(s io.Reader, every time.Duration, stop <-chan struct{}) {
	b := make([]byte, 1)
	for {
		select {
		case <-stop:
			return
		case <-time.After(every):
		}
		if _, err := s.Read(b); err != nil {
			return
		}
	}
}

// A peer that takes an envelope byte by byte holds neither the call that sends it
// past the acknowledgement limit nor the consumer that answers its envelopes, and the
// connection does not outlast the limit of one frame.
//
// spec: SPO-Xpeerlink-OUT-206
func TestASlowReaderHoldsNobody(t *testing.T) {
	w := newWorld(t)
	w.net.SetBuffer(8 << 10)
	a, b := w.two()
	b.noAddr["alice"] = true
	const limit = time.Second
	lb := b.start(func(c *Config) { c.AckTimeout, c.WriteTimeout = limit, 20*time.Second })
	b.listening(t)
	s := a.raw(t, b)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); drip(s, time.Millisecond, stop) }()
	ctx := ctx30(t)
	start := time.Now()
	sent := make(chan error, 1)
	go func() { sent <- lb.Send(ctx, a.fp, make([]byte, 200<<10)) }()
	time.Sleep(100 * time.Millisecond) // the envelope is on its way, and fills the pipe
	if _, err := s.Write(append([]byte{frameEnvelope, 0, 0, 0, 1}, 'x')); err != nil {
		t.Fatal(err)
	}
	d, err := lb.Receive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	if err := d.Ack(); err != nil {
		t.Error(err)
	}
	if held := time.Since(at); held > answerWait+400*time.Millisecond {
		t.Errorf("the answer held the consumer for %s", held)
	}
	if err := <-sent; !errors.Is(err, peerport.ErrNotAcknowledged) {
		t.Error(err)
	}
	if took := time.Since(start); took > 5*limit {
		t.Errorf("Send took %s", took)
	}
	eventually(t, func() bool { return !lb.Presence().Peers[0].State.Online })
	close(stop)
	s.Close()
	wg.Wait()
	closeAll(t, lb)
}

// Peers that open handshakes and say nothing take two places each, so one that means
// it still gets in.
//
// spec: SPO-Xpeerlink-SEC-207
func TestSilentHandshakesLeaveRoomForOthers(t *testing.T) {
	w := newWorld(t)
	names := []string{"mallory", "trudy", "eve"}
	peers := map[string]party.Fingerprint{"alice": {1}}
	for i, n := range names {
		peers[n] = party.Fingerprint{byte(10 + i)}
	}
	b := w.device("bob", 2, peers)
	for n := range peers {
		b.noAddr[n] = true
	}
	lb := b.start(func(c *Config) { c.HandshakeTimeout = time.Minute })
	b.listening(t)
	var open []io.Closer
	for _, n := range names {
		node := w.net.Node(n + ">bob")
		for range helloBurst {
			s, _, err := w.net.Dialer(node, w.net.Node("bob")).Dial(ctx30(t))
			if err != nil {
				t.Fatal(err)
			}
			open = append(open, s)
		}
	}
	hands := func(n string) int {
		lb.mu.Lock()
		defer lb.mu.Unlock()
		return lb.peers[peers[n]].hands
	}
	a := w.device("alice", 1, map[string]party.Fingerprint{"bob": {2}})
	s := a.raw(t, b) // accepted after all of theirs
	for _, n := range names {
		if h := hands(n); h != maxPeerHandshakes {
			t.Errorf("%s has %d handshakes", n, h)
		}
	}
	for _, c := range append(open, s) {
		c.Close()
	}
	eventually(t, func() bool { return hands("mallory")+hands("trudy")+hands("eve")+hands("alice") == 0 })
	closeAll(t, lb)
}

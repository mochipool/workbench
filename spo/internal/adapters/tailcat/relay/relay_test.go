package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
)

func ports(t *testing.T) (tcp, udp int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	return l.Addr().(*net.TCPAddr).Port, u.LocalAddr().(*net.UDPAddr).Port
}

type rig struct {
	mu    sync.Mutex
	state relay.State
	bad   error
	log   []string
}

func (r *rig) set(f func(*relay.State)) { r.mu.Lock(); defer r.mu.Unlock(); f(&r.state) }

func (r *rig) said(t *testing.T, what string) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		r.mu.Lock()
		all := strings.Join(r.log, "\n")
		r.mu.Unlock()
		if strings.Contains(all, what) {
			return
		}
	}
	t.Fatalf("the relay never said %q: %q", what, r.log)
}

func start(t *testing.T, members ...relay.Member) *rig {
	t.Helper()
	cert, k, hash, err := NewCertificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tcp, udp := ports(t)
	r := &rig{state: relay.State{Address: relay.Address{Host: "127.0.0.1", Port: tcp, STUN: udp, Cert: hash}, CertPEM: cert, KeyPEM: k, Members: members}}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- Serve(ctx, Config{State: r.state, Listen: fmt.Sprint("127.0.0.1:", tcp), STUNListen: fmt.Sprint("127.0.0.1:", udp), Every: 20 * time.Millisecond,
			Ready:  func(net.Addr, net.Addr) { close(ready) },
			Reload: func() (relay.State, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.state, r.bad },
			Log:    func(s string) { r.mu.Lock(); defer r.mu.Unlock(); r.log = append(r.log, s) }})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	select {
	case <-ready:
	case err := <-done:
		done <- nil
		t.Fatal(err)
	}
	return r
}

func reader(k key.NodePrivate) func(func([]byte) error) error {
	return func(use func([]byte) error) error { b := k.Raw32(); return use(b[:]) }
}

func public(k key.NodePrivate) party.NodeKey { return party.NodeKey(k.Public().Raw32()) }

func client(t *testing.T, a relay.Address, k key.NodePrivate) *derphttp.Client {
	t.Helper()
	reg := &tailcfg.DERPRegion{RegionID: 1, Nodes: []*tailcfg.DERPNode{{Name: "r", RegionID: 1, HostName: a.Host, CertName: fmt.Sprintf("sha256-raw:%x", a.Cert), DERPPort: a.Port}}}
	c := derphttp.NewRegionClient(k, func(string, ...any) {}, netmon.NewStatic(), func() *tailcfg.DERPRegion { return reg })
	t.Cleanup(func() { c.Close() })
	return c
}

// recv waits for a packet, over reconnections.
func recv(t *testing.T, c *derphttp.Client, want string) {
	t.Helper()
	got := make(chan struct{})
	go func() {
		for {
			m, err := c.Recv()
			if errors.Is(err, derphttp.ErrClientClosed) {
				return
			}
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if p, ok := m.(derp.ReceivedPacket); ok && string(p.Data) == want {
				close(got)
				return
			}
		}
	}()
	select {
	case <-got:
	case <-time.After(30 * time.Second):
		t.Fatalf("%q did not arrive", want)
	}
}

// A member's keys are served and nobody else's. A member taken away is cut off
// while it is connected, and the others go on.
//
// spec: SPO-Xrelay-SEC-001, SPO-Xrelay-IF-004
func TestOnlyMembersAreServed(t *testing.T) {
	a, b, x := key.NewNode(), key.NewNode(), key.NewNode()
	alice, bob := relay.Member{Name: "alice", Keys: []party.NodeKey{public(a)}}, relay.Member{Name: "bob", Keys: []party.NodeKey{public(b)}}
	r := start(t, alice, bob)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	at := r.state.Address
	for _, k := range []key.NodePrivate{a, b} {
		if err := Check(ctx, at, reader(k)); err != nil {
			t.Fatal(err)
		}
	}
	if err := Check(ctx, at, reader(x)); !errors.Is(err, relay.ErrNotAdmitted) {
		t.Fatalf("a stranger: %v", err)
	}
	r.said(t, "refused 1 connection(s)")

	ca, cb := client(t, at, a), client(t, at, b)
	if err := cb.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	send := func(what string) (stop func()) { // until it arrives: a relay keeps nothing
		sctx, stop := context.WithCancel(ctx)
		go func() {
			for sctx.Err() == nil {
				ca.Send(b.Public(), []byte(what))
				time.Sleep(50 * time.Millisecond)
			}
		}()
		return stop
	}
	stop := send("one")
	recv(t, cb, "one")
	stop()

	r.set(func(s *relay.State) {
		s.Members = append(s.Members, relay.Member{Name: "carol", Keys: []party.NodeKey{public(x)}})
	})
	r.said(t, "3 member(s), 3 tunnel key(s) are admitted; 0 were taken away")
	if err := Check(ctx, at, reader(x)); err != nil {
		t.Errorf("a member that came later: %v", err)
	}
	cx := client(t, at, x)
	if err := cx.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cx.Recv(); err != nil {
		t.Fatal(err)
	}
	r.set(func(s *relay.State) { s.Members = s.Members[:2:2] })
	r.said(t, "1 were taken away")
	cut := make(chan struct{})
	go func() {
		for { // the connection ends, and no new one is served
			if _, err := cx.Recv(); err != nil {
				close(cut)
				return
			}
		}
	}()
	select {
	case <-cut:
	case <-time.After(30 * time.Second):
		t.Error("a member taken away keeps its connection")
	}
	if err := Check(ctx, at, reader(x)); !errors.Is(err, relay.ErrNotAdmitted) {
		t.Errorf("a member taken away: %v", err)
	}
	stop = send("two")
	recv(t, cb, "two")
	stop()

	r.set(func(s *relay.State) { r.bad = errors.New("half a file") })
	r.said(t, "stays as it was: half a file")
	if err := Check(ctx, at, reader(a)); err != nil {
		t.Errorf("after an unreadable list: %v", err)
	}
}

// Whatever fails on the way to the list refuses the client.
//
// spec: SPO-Xrelay-SEC-001
func TestTheGateFailsClosed(t *testing.T) {
	g := &gate{refused: func(party.NodeKey) {}}
	if g.admits(party.NodeKey{1}) {
		t.Error("a gate without a list admits")
	}
	m := map[party.NodeKey]bool{{}: true, {1}: true}
	g.allowed.Store(&m)
	if g.admits(party.NodeKey{}) || !g.admits(party.NodeKey{1}) {
		t.Error("the list")
	}
	closeGate, err := g.open()
	if err != nil {
		t.Fatal(err)
	}
	url := gateScheme + "://" + g.id + "/"
	if res, err := http.Post(url, "", strings.NewReader("no json")); err == nil {
		t.Errorf("nonsense is answered: %v", res.Status)
	}
	closeGate()
	if _, err := http.Post(url, "", strings.NewReader("{}")); err == nil {
		t.Error("a closed gate answers")
	}
}

// A client that expects another certificate does not talk to the relay, and the
// relay does not start with one that its address does not name.
//
// spec: SPO-Xrelay-SEC-002
func TestTheCertificateIsPinned(t *testing.T) {
	a := key.NewNode()
	r := start(t, relay.Member{Name: "alice", Keys: []party.NodeKey{public(a)}})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	other := r.state.Address
	other.Cert[0]++
	if err := Check(ctx, other, reader(a)); err == nil || errors.Is(err, relay.ErrNotAdmitted) {
		t.Errorf("another certificate: %v", err)
	}
	s := r.state
	s.Address = other
	if err := Serve(ctx, Config{State: s, Listen: "127.0.0.1:0", STUNListen: "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("a changed file: %v", err)
	}
	t.Setenv("TS_DEBUG_ANY", "1")
	if err := Serve(ctx, Config{State: r.state, Listen: "127.0.0.1:0", STUNListen: "127.0.0.1:0"}); err == nil || !strings.Contains(err.Error(), "TS_DEBUG_ANY") {
		t.Errorf("a debug setting: %v", err)
	}
}

// What a stranger can ask of it: the two probes of a client that measures the way,
// and its own address over STUN. There is no page, no list and no counter.
//
// spec: SPO-Xrelay-SEC-004
func TestWhatIsServed(t *testing.T) {
	r := start(t)
	at := r.state.Address
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // a stranger does not know the certificate
	defer c.CloseIdleConnections()
	for path, want := range map[string]int{"/": 404, "/debug/": 404, "/debug/vars": 404, "/derpmap": 404, "/derp/probe": 200, "/derp/latency-check": 200, "/derp": http.StatusUpgradeRequired} {
		res, err := c.Get(fmt.Sprintf("https://127.0.0.1:%d%s", at.Port, path))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
	}
	u, err := net.Dial("udp", fmt.Sprint("127.0.0.1:", at.STUN))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	id := stun.NewTxID()
	u.SetDeadline(time.Now().Add(20 * time.Second))
	u.Write(stun.Request(id))
	b := make([]byte, 1500)
	n, err := u.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if got, addr, err := stun.ParseResponse(b[:n]); err != nil || got != id || addr.Port() != uint16(u.LocalAddr().(*net.UDPAddr).Port) {
		t.Errorf("STUN: %v %v", addr, err)
	}
}

// One source cannot take every connection.
//
// spec: SPO-Xrelay-SEC-005
func TestConnectionsAreBounded(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newCapped(raw)
	defer l.Close()
	accepted := make(chan net.Conn, maxConnsSource+8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var held []net.Conn
	for range maxConnsSource {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, <-accepted)
	}
	over, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer over.Close()
	over.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := over.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) || len(accepted) != 0 {
		t.Errorf("one more connection was taken: %v", err)
	}
	held[0].Close()
	held[0].Close() // counted once
	again, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	<-accepted
	l.closeAll()
	if len(l.open) != 0 || len(l.per) != 0 {
		t.Errorf("%d open, %v", len(l.open), l.per)
	}
	v6 := func(s string) string { return source(&net.TCPAddr{IP: net.ParseIP(s)}).String() }
	if v6("2001:db8::1") != v6("2001:db8::ffff:1") || v6("2001:db8::1") == v6("2001:db8:0:1::1") || v6("::ffff:192.0.2.1") != "192.0.2.1" {
		t.Error("the sources")
	}
}

package stream

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func fdCount(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	return len(es)
}

// settled polls until get() is at most limit, for up to d, and returns the last
// value.
func settled(d time.Duration, limit int, get func() int) int {
	end := time.Now().Add(d)
	for {
		runtime.GC()
		if v := get(); v <= limit || time.Now().After(end) {
			return v
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Many sequential connections, closed on both sides, leave no goroutine, no
// descriptor and no record behind.
//
// spec: SPO-Xpeerlink-INV-023
func TestManySequentialConnectionsLeakNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("long: waits until every goroutine of 40 connections is gone")
	}
	reg := relayRegion(t)
	n := newNode(t)
	l := startListener(t, reg, n.pub)
	d := dialerFor(t, l, n)

	one := func() {
		c, s, _, _ := connect(t, l, d)
		c.Write([]byte("a"))
		s.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(s, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		s.Write([]byte("b"))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		c.Close()
		s.Close()
	}
	for range 3 { // warm up: the tunnel, DERP and netstack start what they keep
		one()
	}
	baseG := settled(10*time.Second, 0, func() int { return runtime.NumGoroutine() })
	baseF := fdCount(t)
	const rounds = 40
	for range rounds {
		one()
	}
	g := settled(30*time.Second, baseG+2, func() int { return runtime.NumGoroutine() })
	f := settled(30*time.Second, baseF+2, func() int { return fdCount(t) })
	t.Logf("goroutines %d before, %d after %d connections; descriptors %d before, %d after", baseG, g, rounds, baseF, f)
	if g > baseG+2 {
		buf := make([]byte, 1<<18)
		t.Errorf("goroutines grew from %d to %d over %d connections:\n%s", baseG, g, rounds, buf[:runtime.Stack(buf, true)])
	}
	if f > baseF+2 {
		t.Errorf("descriptors grew from %d to %d over %d connections", baseF, f, rounds)
	}
	l.mu.Lock()
	live := len(l.live)
	l.mu.Unlock()
	d.mu.Lock()
	dlive := len(d.live)
	d.mu.Unlock()
	if live != 0 || dlive != 0 {
		t.Fatalf("records left: %d keys on the listener, %d streams on the dialer", live, dlive)
	}
}

// A listener and a dialer that are closed leave no goroutine and no descriptor of
// their own behind.
//
// spec: SPO-Xpeerlink-INV-023
func TestTeardownLeavesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("long: waits until every goroutine of three tunnels is gone")
	}
	reg := relayRegion(t)
	// one round to let the shared test infrastructure and the runtime settle
	warm := newNode(t)
	lw := startListener(t, reg, warm.pub)
	connect(t, lw, dialerFor(t, lw, warm))
	baseG := settled(5*time.Second, 0, func() int { return runtime.NumGoroutine() })
	baseF := fdCount(t)

	for range 3 {
		nkey, _ := RandomKey()
		psk, _ := RandomKey()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		l, err := Listen(ctx, ListenerConfig{NodeKey: KeyBytes(nkey), PSK: KeyBytes(psk), Allowed: nil, Region: reg, Logf: quietLogf, DrainTimeout: testDrain})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
		select {
		case <-l.Done():
		case <-time.After(20 * time.Second):
			t.Fatal("teardown did not finish")
		}
	}
	g := settled(30*time.Second, baseG+2, func() int { return runtime.NumGoroutine() })
	f := settled(30*time.Second, baseF+2, func() int { return fdCount(t) })
	t.Logf("goroutines %d before, %d after three listeners were started and closed; descriptors %d before, %d after", baseG, g, baseF, f)
	if g > baseG+2 || f > baseF+2 {
		buf := make([]byte, 1<<18)
		t.Errorf("a closed listener leaves goroutines (%d -> %d) or descriptors (%d -> %d):\n%s", baseG, g, baseF, f, buf[:runtime.Stack(buf, true)])
	}
}

// ---- sockets ----

type osSocket struct {
	local string
	port  int
	state string
	inode string
}

// procSockets lists the sockets of one /proc/self/net table.
func procSockets(t *testing.T, name string) []osSocket {
	t.Helper()
	f, err := os.Open("/proc/self/net/" + name)
	if err != nil {
		if strings.HasSuffix(name, "6") {
			return nil // a host without IPv6 has no such table
		}
		t.Skipf("no /proc/self/net/%s: %v", name, err)
	}
	defer f.Close()
	var out []osSocket
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 10 {
			continue
		}
		var port int
		if i := strings.LastIndex(fs[1], ":"); i >= 0 {
			for _, c := range fs[1][i+1:] {
				port = port*16 + hexVal(byte(c))
			}
		}
		out = append(out, osSocket{local: fs[1], port: port, state: fs[3], inode: fs[9]})
	}
	return out
}

func hexVal(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	}
	return 0
}

func newSockets(before, after []osSocket) []osSocket {
	seen := map[string]bool{}
	for _, s := range before {
		seen[s.inode] = true
	}
	var out []osSocket
	for _, s := range after {
		if !seen[s.inode] {
			out = append(out, s)
		}
	}
	return out
}

// leftUDP is the UDP sockets that are open and were not before, once they have had
// time to close. An engine that still runs in the process (a listener, an earlier
// dialer) asks the router for a port mapping now and then, on a socket of its own
// that lives for a moment (tailscale.com/net/portmapper, "udp4" on ":0"): one look
// can catch it. A socket that was left open stays open, and is returned.
func leftUDP(t *testing.T, before []osSocket) []osSocket {
	t.Helper()
	var left []osSocket
	settled(5*time.Second, 0, func() int {
		_, now := allSockets(t)
		left = newSockets(before, now)
		return len(left)
	})
	return left
}

// boundUDP is the UDP sockets that were opened since before and stay open: those
// that every look over a second finds. A probe for a port mapping lives a quarter
// of a second (see leftUDP), so it is in some looks and not in all.
func boundUDP(t *testing.T, before []osSocket) []osSocket {
	t.Helper()
	_, now := allSockets(t)
	kept := newSockets(before, now)
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
		_, now := allSockets(t)
		still := map[string]bool{}
		for _, s := range now {
			still[s.inode] = true
		}
		kept = slices.DeleteFunc(kept, func(s osSocket) bool { return !still[s.inode] })
	}
	return kept
}

// The look for sockets that were left open tells one that closes by itself from one
// that stays.
func TestLeftUDPTellsALeakFromAProbe(t *testing.T) {
	if testing.Short() {
		t.Skip("long: waits for a socket that never closes")
	}
	_, before := allSockets(t)
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { probe.Close() })
	if left := leftUDP(t, before); len(left) != 0 {
		t.Errorf("a socket that closed after a moment is reported: %+v", left)
	}
	leak, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer leak.Close()
	if left := leftUDP(t, before); len(left) != 1 {
		t.Errorf("a socket that stays open: %d reported, want 1", len(left))
	}
	probe, err = net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(250*time.Millisecond, func() { probe.Close() })
	if bound := boundUDP(t, before); len(bound) != 1 {
		t.Errorf("one socket stays and one closes after a moment: %d counted as bound, want 1", len(bound))
	}
}

// allSockets lists the sockets that this test process holds open. The tables
// in /proc/self/net cover the whole network namespace, so they also list the
// sockets of every other process in it: under `go test ./...` the test binaries
// of other packages (each with its own tailcat engines) run beside this one, in
// the same namespace. Only the rows whose inode is one of this process's
// descriptors are kept. The descriptors are read after the tables: a socket
// that is listed and still open is then among them.
func allSockets(t *testing.T) (tcp, udp []osSocket) {
	t.Helper()
	tcp = append(procSockets(t, "tcp"), procSockets(t, "tcp6")...)
	udp = append(procSockets(t, "udp"), procSockets(t, "udp6")...)
	own := ownSocketInodes(t)
	return onlyOwn(tcp, own), onlyOwn(udp, own)
}

// ownSocketInodes returns the inodes of the sockets among this process's
// descriptors ("socket:[inode]").
func ownSocketInodes(t *testing.T) map[string]bool {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	own := map[string]bool{}
	for _, e := range es {
		target, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil {
			continue // closed since the directory was read
		}
		if ino, ok := strings.CutPrefix(target, "socket:["); ok {
			own[strings.TrimSuffix(ino, "]")] = true
		}
	}
	return own
}

func onlyOwn(all []osSocket, own map[string]bool) []osSocket {
	var out []osSocket
	for _, s := range all {
		if own[s.inode] {
			out = append(out, s)
		}
	}
	return out
}

// Neither side opens a TCP socket that listens, and the served port is not an
// operating-system port: it exists only inside the tunnel. Each side does bind
// ONE UDP socket per address family on an operating-system port (tailcat's
// WireGuard engine, magicsock, ListenPort 0): this test records what it is and
// that nothing else is.
//
// spec: SPO-Xpeerlink-SEC-034
func TestOSSockets(t *testing.T) {
	reg := relayRegion(t) // the in-process DERP and STUN servers open their own sockets first
	tcp0, udp0 := allSockets(t)

	n := newNode(t)
	l := startListener(t, reg, n.pub)
	nudp := boundUDP(t, udp0)
	tcp1, udp1 := allSockets(t)
	ntcp := newSockets(tcp0, tcp1)
	for _, s := range ntcp {
		t.Logf("relay side, new TCP socket: %+v", s)
		if s.state == "0A" {
			t.Errorf("the relay side listens on an operating-system TCP socket: %+v", s)
		}
		if s.port == int(DefaultPort) {
			t.Errorf("a TCP socket uses the served port: %+v", s)
		}
	}
	for _, s := range nudp {
		t.Logf("relay side, new UDP socket: %+v", s)
	}
	if len(nudp) == 0 {
		t.Error("the relay side bound no UDP socket: tailcat changed, and the claim in the package comment is out of date")
	}
	relayUDP := len(nudp)

	d := dialerFor(t, l, n)
	connect(t, l, d)
	tcp2, udp2 := allSockets(t)
	for _, s := range newSockets(tcp1, tcp2) {
		t.Logf("client side, new TCP socket: %+v", s)
		if s.state == "0A" {
			t.Errorf("the client side listens on an operating-system TCP socket: %+v", s)
		}
		if s.port == int(DefaultPort) {
			t.Errorf("a TCP socket uses the served port: %+v", s)
		}
	}
	cudp := boundUDP(t, udp1)
	_, udp2 = allSockets(t) // with every socket the client side keeps
	for _, s := range cudp {
		t.Logf("client side, new UDP socket: %+v", s)
	}
	if len(cudp) == 0 || len(cudp) > relayUDP {
		t.Errorf("the client side bound %d UDP sockets, the relay side %d", len(cudp), relayUDP)
	}
	// opening many streams opens no further socket of either kind
	for range 5 {
		c, s, _, _ := connect(t, l, d)
		c.Close()
		s.Close()
	}
	tcp3, _ := allSockets(t)
	for _, s := range newSockets(tcp2, tcp3) {
		if s.state == "0A" || s.port == int(DefaultPort) {
			t.Errorf("a stream opened a socket: %+v", s)
		}
	}
	if left := leftUDP(t, udp2); len(left) != 0 {
		t.Errorf("five streams opened %d UDP sockets: %+v", len(left), left)
	}
}

//go:build linux

package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The journeys between peers on networks of their own: the real binary, each operator on
// a host of the small internet that tools/netlab.sh makes of network namespaces, behind a
// router of their own, and the group's relay on a public address.
//
//	SPO_NETLAB=1 go test -p 1 -count=1 -timeout 60m -run TestNetlab ./cmd/spo/
//
// It needs root, ip (iproute2), nft (nftables) and python3; the script says what the
// networks are. SPO_PROCS_BIN names a binary to test instead of building one.
//
// The chain is a stand-in on the loopback of each host. When a test ends, every packet
// that any program sent to an address outside the lab, a name server included, is a
// failure: the operators named one relay and nothing else.
const (
	labRelay = "203.0.113.6"
	labDave  = "203.0.113.10"
	labHomeA = "203.0.113.14"
	labHomeB = "203.0.113.18"
	labCafe  = "203.0.113.30"
	labNS    = "/run/netns/spo-netns-"
)

type netlab struct {
	script string
	at     map[string]string // the host of a person whose name is not a host's
}

// newLab makes the networks, once for each test.
func newLab(t *testing.T) *procWorld {
	t.Helper()
	if os.Getenv("SPO_NETLAB") == "" {
		t.Skip("networks of their own need root and minutes: set SPO_NETLAB=1 (tools/netlab.sh)")
	}
	script, err := filepath.Abs("../../../tools/netlab.sh")
	if err != nil {
		t.Fatal(err)
	}
	bin := builtBinary(t)
	l := &netlab{script: script, at: map[string]string{}}
	l.do(t, "up")
	t.Cleanup(func() {
		for _, s := range strings.Split(strings.TrimSpace(l.do(t, "strays")), "\n") {
			if s != "" {
				t.Errorf("a packet for a host that nobody chose: %s", s)
			}
		}
		if f := l.do(t, "foreign"); f != "" {
			t.Logf("sent to private addresses of other networks, and dropped by the router:\n%s", f)
		}
		l.do(t, "down")
	})
	return procWorldOf(t, bin, l)
}

func (l *netlab) do(t *testing.T, args ...string) string {
	t.Helper()
	out, err := osexec.Command(l.script, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("netlab.sh %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func (l *netlab) host(who string) string {
	if h := l.at[who]; h != "" {
		return h
	}
	return who
}

// command runs args where who is.
func (l *netlab) command(who string, args ...string) *osexec.Cmd {
	if l != nil {
		args = append([]string{l.script, "exec", l.host(who)}, args...)
	}
	return osexec.Command(args[0], args[1:]...)
}

// serve lets a stand-in of this process answer on the same loopback address of each host.
func (l *netlab) serve(t *testing.T, srv *http.Server, at net.Addr) {
	t.Helper()
	if l == nil {
		return
	}
	for _, h := range []string{"alice", "bob", "carol", "dave", "erin"} {
		type made struct {
			net.Listener
			error
		}
		c := make(chan made)
		go func() { // a thread of its own, which ends with this function, because it is not unlocked
			runtime.LockOSThread()
			ns, err := os.Open(labNS + h)
			if err != nil {
				c <- made{nil, err}
				return
			}
			defer ns.Close()
			if err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
				c <- made{nil, err}
				return
			}
			ln, err := net.Listen("tcp", at.String())
			c <- made{ln, err}
		}()
		m := <-c
		if m.error != nil {
			t.Fatal(m.error)
		}
		go srv.Serve(m.Listener) // closed with srv
		t.Cleanup(func() { m.Listener.Close() })
	}
}

// sent is how many bytes the host sent to an address by "udp" or "tcp".
func (l *netlab) sent(t *testing.T, who, to, proto string) (n int) {
	t.Helper()
	for _, line := range strings.Split(l.do(t, "traffic", l.host(who)), "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == to && f[1] == proto {
			n, _ = strconv.Atoi(f[2])
		}
	}
	return n
}

// count waits until text is n times in the output of p, and says how long that took.
func (p *osProc) count(t *testing.T, text string, n int, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for strings.Count(p.out.String(), text) < n {
		if time.Since(start) > limit {
			t.Fatalf("not %d times in %v: %q\n%s", n, limit, text, p.out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return time.Since(start).Round(100 * time.Millisecond)
}

// talk sends a message and waits until it is read there and the receipt is back.
func talk(t *testing.T, from *operator, fp *osProc, to *operator, tp *osProc, text string, limit time.Duration) time.Duration {
	t.Helper()
	receipt := "was delivered to " + to.name + "'s device"
	n := strings.Count(fp.out.String(), receipt)
	start := time.Now()
	from.do("message", to.name, text)
	head, _, _ := strings.Cut(text, " xxx") // a session breaks a long line
	tp.count(t, "    | "+head, 1, limit)
	fp.count(t, receipt, n+1, limit)
	return time.Since(start).Round(100 * time.Millisecond)
}

// bulk is text that is seen in a count of bytes.
const bulkBytes = 1500

// path sends some messages and says which way they went: "direct" to the peer's public
// address, or "relay".
func (w *procWorld) path(t *testing.T, from *operator, fp *osProc, to *operator, tp *osProc, public string) string {
	t.Helper()
	l := w.lab
	direct, relayed := l.sent(t, from.name, public, "udp"), l.sent(t, from.name, labRelay, "tcp")
	const n = 6
	for i := range n {
		text := fmt.Sprintf("bulk %d %d ", time.Now().UnixNano(), i)
		text += strings.Repeat("x", bulkBytes-len(text))
		talk(t, from, fp, to, tp, text, time.Minute)
	}
	direct, relayed = l.sent(t, from.name, public, "udp")-direct, l.sent(t, from.name, labRelay, "tcp")-relayed
	t.Logf("%s to %s: %d bytes direct, %d by the relay", from.name, to.name, direct, relayed)
	switch {
	case direct > n*bulkBytes && relayed < n*bulkBytes/2:
		return "direct"
	case relayed > n*bulkBytes && direct < n*bulkBytes/2:
		return "relay"
	}
	return "both"
}

// settles waits for the way that messages take to become want.
func (w *procWorld) settles(t *testing.T, want string, from *operator, fp *osProc, to *operator, tp *osProc, public string, limit time.Duration) {
	t.Helper()
	start, got := time.Now(), ""
	for time.Since(start) < limit {
		if got = w.path(t, from, fp, to, tp, public); got == want {
			t.Logf("%s to %s: %s after %v", from.name, to.name, want, time.Since(start).Round(time.Second))
			return
		}
		time.Sleep(3 * time.Second)
	}
	t.Errorf("%s to %s goes %s after %v, want %s", from.name, to.name, got, limit, want)
}

// group is members who have an identity, met by cards, and are admitted at the relay.
func (w *procWorld) group(t *testing.T, names ...string) (ps []*operator) {
	t.Helper()
	for _, n := range names {
		o := w.newcomer(t, n)
		o.identity()
		ps = append(ps, o)
	}
	for i, a := range ps {
		for _, b := range ps[i+1:] {
			meet(a, b, "--role", "signer")
		}
	}
	w.admit(t, ps...)
	return ps
}

// Two operators at home, each behind an ordinary router, on private networks with the
// same addresses. They find a direct way, and keep a session while one of them moves to
// another network, the relay restarts and one side loses UDP.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-INV-001, SPO-Xrelay-INV-001, SPO-Xrelay-INV-002
func TestNetlabTwoHomes(t *testing.T) {
	w := newLab(t)
	r := w.openRelay(t)
	ps := w.group(t, "alice", "bob")
	alice, bob := ps[0], ps[1]
	mustHave(t, alice.do("relay", "check"), "admitted      this device", "admitted      the calls of bob")
	a, b := alice.session("session"), bob.session("session")
	t.Logf("online after %v", max(a.count(t, "bob is online", 1, time.Minute), b.count(t, "alice is online", 1, time.Minute)))
	talk(t, alice, a, bob, b, "from home to home", time.Minute)
	talk(t, bob, b, alice, a, "and back", time.Minute)
	w.settles(t, "direct", alice, a, bob, b, labHomeB, time.Minute)
	w.settles(t, "direct", bob, b, alice, a, labHomeA, time.Minute)

	// alice takes her computer to another network, with the session open
	w.lab.do(t, "move", "alice", "cafe")
	t.Logf("a message after the move took %v", talk(t, alice, a, bob, b, "from the cafe", 2*time.Minute))
	t.Logf("and the answer %v", talk(t, bob, b, alice, a, "to the cafe", 2*time.Minute))
	w.settles(t, "direct", alice, a, bob, b, labHomeB, time.Minute)
	t.Logf("alice went offline %d times for bob", strings.Count(b.out.String(), "alice is offline"))

	// the relay restarts: what goes directly does not notice
	r.kill(t)
	talk(t, alice, a, bob, b, "while the relay is away", time.Minute)
	r = w.serveRelay(t)

	// bob's provider drops UDP from now on
	time.Sleep(15 * time.Second) // both are back at the relay
	w.lab.do(t, "udp", "home-b", "off")
	t.Logf("a message after UDP was lost took %v", talk(t, alice, a, bob, b, "without UDP", 2*time.Minute))
	w.settles(t, "relay", alice, a, bob, b, labHomeB, time.Minute)

	// and now it is needed: it restarts again
	r.kill(t)
	alice.do("message", "bob", "waits for the relay")
	time.Sleep(20 * time.Second)
	r = w.serveRelay(t)
	t.Logf("delivered %v after the relay came back", b.count(t, "    | waits for the relay", 1, 3*time.Minute))
	b.stop(t)
	a.stop(t)
	r.stop(t)
}

// Four networks: an ordinary router, one with a new port for each destination, one that
// lets no UDP through, and a public address. Whoever cannot find a direct way talks
// through the relay, and nobody has to know.
//
// spec: SPO-Xmail-IF-021, SPO-Xrelay-IF-003, SPO-Xrelay-INV-002
func TestNetlabFourNetworks(t *testing.T) {
	w := newLab(t)
	r := w.openRelay(t)
	ps := w.group(t, "alice", "carol", "dave", "erin")
	var open []*osProc
	for _, o := range ps {
		open = append(open, o.session("session"))
	}
	for i, p := range open {
		for j, o := range ps {
			if i != j {
				p.count(t, o.name+" is online", 1, 2*time.Minute)
			}
		}
	}
	const alice, carol, dave, erin = 0, 1, 2, 3
	public := []string{labHomeA, "203.0.113.22", labDave, "203.0.113.26"}
	for _, c := range []struct {
		from, to int
		want     string
	}{
		{alice, dave, "direct"},
		{carol, dave, "direct"}, // a hard NAT and a public address
		{alice, carol, "relay"}, // each destination sees another port of carol
		{carol, alice, "relay"},
		{erin, alice, "relay"},
		{erin, dave, "relay"},
		{carol, erin, "relay"},
	} {
		w.settles(t, c.want, ps[c.from], open[c.from], ps[c.to], open[c.to], public[c.to], time.Minute)
	}
	for _, p := range open {
		p.stop(t)
	}
	r.stop(t)
}

// Mail for a device that is not there waits at the sender, and is delivered when the
// device serves: one on a public address, one behind a router.
//
// spec: SPO-Xmail-IF-022, SPO-Xmail-INV-001
func TestNetlabServiceMode(t *testing.T) {
	w := newLab(t)
	r := w.openRelay(t)
	ps := w.group(t, "bob", "carol", "dave")
	bob, carol, dave := ps[0], ps[1], ps[2]
	b := bob.session("session")
	b.waitFor(t, "Session of ")
	for _, o := range []*operator{carol, dave} {
		bob.do("message", o.name, "read this when you are back")
		mustHave(t, bob.do("outbox"), "waiting: "+o.name+" has not been online yet")
		s := o.session("serve")
		t.Logf("%s has it after %v", o.name, b.count(t, "was delivered to "+o.name+"'s device", 1, 2*time.Minute))
		mustHave(t, o.do("inbox"), `"read this when you are back"`)
		notLeaked(t, s.out.String(), "read this when you are back")
		defer s.stop(t)
	}
	b.stop(t)

	// the service stays, and the sender comes and goes
	dave.do("message", "carol", "from service to service")
	eventually(t, "a message between the services", func() bool { return strings.Contains(carol.do("inbox"), `"from service to service"`) })
	carol.do("message", "bob", "you were away")
	b = bob.session("session")
	b.count(t, "    | you were away", 1, 2*time.Minute)
	b.stop(t)
	_ = r
}

// A co-owner behind a hard NAT signs a pool registration that is made at home, and it
// goes to the chain.
//
// spec: SPO-Xparty-OUT-008, SPO-Xmail-IF-021
func TestNetlabCoOwnerSigns(t *testing.T) {
	w := newLab(t)
	w.lab.at["bob"] = "carol" // the office
	r := w.openRelay(t)
	alice, bob := w.newcomer(t, "alice"), w.newcomer(t, "bob")
	coSign(t, w.chain, alice, bob)
	w.admit(t, alice, bob)
	a, b := alice.session("session"), bob.session("session")
	b.count(t, "is pending. Read it with: spo party review", 1, 2*time.Minute)
	m := reviewIDRE.FindStringSubmatch(bob.do("inbox"))
	if m == nil {
		t.Fatal("the inbox names no request")
	}
	mustHave(t, bob.do(bob.g("party", "review", m[1])...), "BEFORE YOU SIGN", "certificate  pool-registration", `"register quartz"`)
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", m[1])...), "Signed.")
	a.count(t, "The collection is complete: finish it with spo pool register quartz apay", 1, 2*time.Minute)
	b.stop(t)
	a.stop(t)
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...), "Submitted transaction ")
	if n := len(w.chain.submitted); n != 1 {
		t.Errorf("%d transactions were submitted", n)
	}
	r.stop(t)
}

// A long and lossy line, 150 ms each way and 2 % of the packets lost, on the direct way
// and through the relay; and a line that is dead for a minute.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-INV-001
func TestNetlabBadLine(t *testing.T) {
	w := newLab(t)
	r := w.openRelay(t)
	w.lab.do(t, "slow", "home-a", "150", "2")
	ps := w.group(t, "alice", "bob")
	alice, bob := ps[0], ps[1]
	a, b := alice.session("session"), bob.session("session")
	a.count(t, "bob is online", 1, 2*time.Minute)
	b.count(t, "alice is online", 1, 2*time.Minute)
	w.settles(t, "direct", alice, a, bob, b, labHomeB, 2*time.Minute)
	w.lab.do(t, "udp", "home-a", "off")
	t.Logf("after UDP was lost: %v", talk(t, bob, b, alice, a, "without UDP", 2*time.Minute))
	w.settles(t, "relay", alice, a, bob, b, labHomeB, 2*time.Minute)

	w.lab.do(t, "cut", "home-a", "on")
	bob.do("message", "alice", "are you there?")
	t.Logf("bob says that alice is offline after %v", b.count(t, "alice is offline", 1, 2*time.Minute))
	w.lab.do(t, "cut", "home-a", "off")
	t.Logf("delivered %v after the line came back", a.count(t, "    | are you there?", 1, 2*time.Minute))
	b.stop(t)
	a.stop(t)
	r.stop(t)
}

// A peer is revoked while it is connected: it sees that within seconds, on a direct way
// and through the relay, and nothing of it is taken any more.
//
// spec: SPO-Xpeerlink-SEC-204, SPO-Xpeerlink-OUT-780
func TestNetlabRevoked(t *testing.T) {
	w := newLab(t)
	r := w.openRelay(t)
	ps := w.group(t, "alice", "bob", "erin")
	alice, bob, erin := ps[0], ps[1], ps[2]
	a, b, e := alice.session("session"), bob.session("session"), erin.session("session")
	a.count(t, "bob is online", 1, time.Minute)
	a.count(t, "erin is online", 1, time.Minute)
	b.count(t, "alice is online", 1, time.Minute)
	e.count(t, "alice is online", 1, time.Minute)
	for _, c := range []struct {
		o *operator
		p *osProc
	}{{erin, e}, {bob, b}} {
		n := strings.Count(c.p.out.String(), "alice is offline")
		alice.answer([]string{"y"}, "party", "revoke", c.o.name)
		took := c.p.count(t, "alice is offline", n+1, 2*time.Minute)
		t.Logf("%s sees it after %v", c.o.name, took)
		if took > 15*time.Second {
			t.Errorf("%s was shown as connected to a device that had revoked it for %v", c.o.name, took)
		}
		c.o.do("message", "alice", "do you still read this?")
	}
	talk(t, bob, b, erin, e, "and we go on", time.Minute)
	time.Sleep(10 * time.Second)
	notLeaked(t, a.out.String()+alice.do("inbox"), "do you still read this?")
	b.stop(t)
	e.stop(t)
	a.stop(t)
	r.stop(t)
}

// Two operators who are never online together, and a third who holds their mail.
//
// spec: SPO-Xmail-IF-021
func TestNetlabHolder(t *testing.T) {
	w := newLab(t)
	r := w.openRelay(t)
	ps := w.group(t, "alice", "carol", "dave")
	alice, carol, dave := ps[0], ps[1], ps[2]
	alice.do("party", "hold", "allow", "dave", "--for", "carol", "--yes")
	carol.do("party", "hold", "allow", "dave", "--for", "alice", "--yes")
	dave.do("party", "hold", "offer", "alice", "carol")
	s := dave.session("serve")
	holds := func(o *operator, peer string) {
		eventually(t, o.name+" knows that dave holds", func() bool {
			return regexp.MustCompile(`dave may hold the mail between you and ` + peer + `: active`).MatchString(o.do("party", "hold", "list"))
		})
	}
	// each has to meet dave twice or so for the terms to go round
	c := carol.session("session")
	a := alice.session("session")
	holds(alice, "carol")
	holds(carol, "alice")
	c.stop(t)
	a.waitFor(t, "carol is offline")
	alice.do("message", "carol", "when you are back")
	eventually(t, "dave has it", func() bool { return strings.Contains(alice.do("outbox"), "held by dave's device") })
	a.stop(t)
	c = carol.session("session")
	c.count(t, "    | when you are back", 1, 2*time.Minute)
	carol.do("message", "alice", "I am")
	eventually(t, "dave has the answer", func() bool { return strings.Contains(carol.do("outbox"), "held by dave's device") })
	c.stop(t)
	a = alice.session("session")
	a.count(t, "    | I am", 1, 2*time.Minute)
	a.count(t, "a receipt from carol: their device has the message ", 1, 2*time.Minute) // by dave
	a.stop(t)
	s.stop(t)
	r.stop(t)
}

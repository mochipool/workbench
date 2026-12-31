package peerlink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/peerlinkv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	domain "github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/streamport"
	"github.com/mochipool/workbench/spo/test/h2raw"
)

func deliver(id uint32) []byte { return h2raw.Call(id, pb.PeerMail_Deliver_FullMethodName) }
func collect(id uint32) []byte { return h2raw.Call(id, pb.PeerMail_Collect_FullMethodName) }

func encoded(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func envelope(id uint32, sealed []byte) []byte {
	return h2raw.Message(id, encoded(&pb.Envelope{Sealed: sealed}))
}

func receipt(id uint32, hash []byte, o pb.Receipt_Outcome) []byte {
	return h2raw.Message(id, encoded(&pb.Receipt{EnvelopeSha256: hash, Outcome: o}))
}

// offline waits until the link has given its one peer's connection up.
func offline(t *testing.T, what string, l *Link) {
	t.Helper()
	pr := l.Presence()
	for pr.Peers[0].State.Online {
		var err error
		if pr, err = l.WaitPresence(ctx30(t), pr.Version); err != nil {
			t.Fatalf("%s: the connection is still there: %v", what, err)
		}
	}
}

// Whatever is not of the contract ends the connection: a message of another size or
// form, a call that the service does not have, one call too many.
//
// spec: SPO-Xpeerlink-SEC-205, SPO-Xpeerlink-SEC-903, SPO-Xpeerlink-SEC-905, SPO-Xpeerlink-SEC-906
func TestProtocolViolationsEndTheConnection(t *testing.T) {
	flood := []byte{}
	for i := range window + 1 {
		flood = append(flood, envelope(1, []byte{byte(i + 1)})...)
	}
	resets := []byte{}
	for i := range uint32(200) {
		resets = slices.Concat(resets, deliver(2*i+1), h2raw.Frame(h2raw.RST, 0, 2*i+1, []byte{0, 0, 0, 8}))
	}
	pings := bytes.Repeat(h2raw.Frame(h2raw.Ping, 0, 0, make([]byte, 8)), 5000)
	unknown := protowire.AppendBytes(protowire.AppendTag(encoded(&pb.Envelope{Sealed: []byte{1}}), 9, protowire.BytesType), []byte("new"))
	both := func(b ...[]byte) []byte {
		return slices.Concat(h2raw.Preface(), deliver(1), collect(3), slices.Concat(b...))
	}
	only := func(b ...[]byte) []byte { return slices.Concat(h2raw.Preface(), slices.Concat(b...)) }
	sum := sha256.Sum256([]byte("never sent"))
	for name, sent := range map[string][]byte{
		"an envelope over the limit":     both(envelope(1, make([]byte, party.MaxEnvelopeBytes+1))),
		"a length of 4 GiB":              both(h2raw.Prefixed(1, 0, 1<<32-1, nil)),
		"an empty envelope":              both(envelope(1, nil)),
		"no message at all":              both(h2raw.Message(1, []byte{0xff, 0xff})),
		"an unknown field":               both(h2raw.Message(1, unknown)),
		"a compressed message":           both(h2raw.Prefixed(1, 1, 1, []byte{1})),
		"a short hash in a receipt":      both(receipt(3, sum[:31], pb.Receipt_OUTCOME_HANDLED)),
		"a receipt of nothing":           both(receipt(3, sum[:], pb.Receipt_OUTCOME_HANDLED)),
		"a receipt with no outcome":      both(receipt(3, sum[:], 0)),
		"a receipt with another outcome": both(receipt(3, sum[:], 7)),
		"more than the window":           both(flood),
		"one envelope twice":             both(envelope(1, []byte{1}), envelope(1, []byte{1})),
		"a call made twice":              only(deliver(1), deliver(3)),
		"a third call":                   both(deliver(5)),
		"an unknown method":              only(h2raw.Call(1, "/spo.peerlink.v1.PeerMail/Admin")),
		"another service":                only(h2raw.Call(1, "/spo.coordinator.v1.Coordinator/Collect")),
		"the next version":               only(h2raw.Call(1, "/spo.peerlink.v2.PeerMail/Deliver")),
		"reflection":                     only(h2raw.Call(1, "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo")),
		"no path of a method":            only(h2raw.Call(1, "nothing")),
		"a call without a deadline":      only(h2raw.Call(1, pb.PeerMail_Deliver_FullMethodName, "grpc-timeout", "")),
		"calls opened and reset":         only(resets),
		"a flood of pings":               both(pings),
		"no HTTP/2":                      []byte(strings.Repeat("GET / HTTP/1.1\r\n\r\n", 10)),
		"the frame of the old protocol":  {2, 0, 0, 0, 1, 'x'},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.two()
			b.noAddr["alice"] = true
			// Longer than the test waits: nothing here may be ended by a timer.
			lb := b.start(func(c *Config) { c.HandshakeTimeout = time.Minute })
			b.listening(t)
			s := a.raw(t, b)
			if !lb.Presence().Peers[0].State.Online {
				t.Fatal("the hello was not enough to be online")
			}
			read := make(chan struct{})
			go func() { defer close(read); io.Copy(io.Discard, s) }()
			s.Write(sent)
			if name == "the frame of the old protocol" { // too short to be told from a slow preface
				s.Close()
			}
			offline(t, name, lb)
			s.Close()
			<-read
			closeAll(t, lb)
		})
	}
}

// What gRPC ends by itself without a word to a handler, the headers that are too
// long, leaves a connection without its calls, and that one does not last.
//
// spec: SPO-Xpeerlink-SEC-903, SPO-Xpeerlink-SEC-905
func TestAConnectionWithoutItsCallsEnds(t *testing.T) {
	for name, sent := range map[string][]byte{
		"nothing":       {},
		"the preface":   h2raw.Preface(),
		"one call":      append(h2raw.Preface(), deliver(1)...),
		"long headers":  append(h2raw.Preface(), h2raw.Call(1, pb.PeerMail_Deliver_FullMethodName, "x-long", strings.Repeat("a", 15<<10))...),
		"a compression": append(h2raw.Preface(), h2raw.Call(1, pb.PeerMail_Deliver_FullMethodName, "grpc-encoding", "gzip")...),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.two()
			b.noAddr["alice"] = true
			lb := b.start(func(c *Config) { c.HandshakeTimeout = 700 * time.Millisecond })
			b.listening(t)
			s := a.raw(t, b)
			go func() { s.Write(sent) }()
			io.Copy(io.Discard, s)
			offline(t, name, lb)
			s.Close()
			closeAll(t, lb)
		})
	}
}

// A message that begins and does not go on ends with the connection, after the
// silence that is allowed; its deadline is not needed for that.
//
// spec: SPO-Xpeerlink-OUT-204
func TestAStalledMessageEndsTheConnection(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	lb := b.start(func(c *Config) { c.PingEvery, c.Silence = time.Second, 2*time.Second })
	b.listening(t)
	s := a.raw(t, b)
	go io.Copy(io.Discard, s)
	s.Write(slices.Concat(h2raw.Preface(), deliver(1), collect(3), h2raw.Prefixed(1, 0, 1000, []byte("half"))))
	start := time.Now()
	offline(t, "a stalled message", lb)
	if took := time.Since(start); took < time.Second || took > 10*time.Second {
		t.Errorf("it ended after %s", took)
	}
	s.Close()
	closeAll(t, lb)
}

// The deadline of a call ends the connection, and the peers make a new one.
//
// spec: SPO-Xpeerlink-SEC-903
func TestAConnectionIsMadeAnewAfterItsAge(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	lb := b.start(nil)
	b.listening(t)
	la := a.start(func(c *Config) { c.MaxAge = time.Second })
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

// Nothing of HTTP/2 is looked at before the hello: a peer that begins with it, with
// calls in it, gets no byte and is not online. So is one whose hello is refused.
//
// spec: SPO-Xpeerlink-SEC-902
func TestNoCallBeforeTheHello(t *testing.T) {
	calls := slices.Concat(h2raw.Preface(), deliver(1), collect(3), envelope(1, []byte("x")))
	for name, first := range map[string]func(*device, *device) []byte{
		"none":       func(a, b *device) []byte { return nil },
		"a bad one":  func(a, b *device) []byte { return helloOf(serviceName, []byte("no hello")) },
		"an old one": func(a, b *device) []byte { return []byte{1, 0, 0, 0, 1, 'x'} },
		"another service": func(a, b *device) []byte {
			env, _, _ := a.Hello(nil, b.fp, party.LinkHello{Dial: a.w.net.Node("alice>bob").Key, Listen: a.w.net.Node("bob").Key})
			return helloOf("spo.peerlink.v2", env)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.two()
			b.noAddr["alice"] = true
			lb := b.start(nil)
			b.listening(t)
			seen := lb.Presence().Version
			s, _, err := w.net.Dialer(w.net.Node("alice>bob"), w.net.Node("bob")).Dial(ctx30(t))
			if err != nil {
				t.Fatal(err)
			}
			go func() { s.Write(append(first(a, b), calls...)) }()
			if got, _ := io.ReadAll(s); len(got) != 0 {
				t.Errorf("it was answered: %q", got)
			}
			s.Close()
			if p := lb.Presence(); p.Version != seen || p.Peers[0].State.Online {
				t.Error("it was online")
			}
			closeAll(t, lb)
		})
	}
}

func helloOf(service string, sealed []byte) []byte {
	var b bytes.Buffer
	if err := grpcwire.WriteHello(&b, service, sealed); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// A hello that was said once is refused on another connection, also with all that
// followed it.
//
// spec: SPO-Xpeerlink-SEC-202
func TestARecordedConnectionCannotBeReplayed(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	lb := b.start(nil)
	b.listening(t)
	n := w.net.Node("alice>bob")
	env, _, _ := a.Hello(nil, b.fp, party.LinkHello{Dial: n.Key, Listen: w.net.Node("bob").Key})
	said := slices.Concat(helloOf(serviceName, env), h2raw.Preface(), deliver(1), collect(3))
	for i := range 2 {
		s, _, err := w.net.Dialer(n, w.net.Node("bob")).Dial(ctx30(t))
		if err != nil {
			t.Fatal(err)
		}
		s.Write(said)
		var first [1]byte
		if _, err := io.ReadFull(s, first[:]); (err == nil) != (i == 0) {
			t.Errorf("connection %d: %v", i+1, err)
		}
		s.Close()
	}
	closeAll(t, lb)
}

// Both sides say that a peer is of another version, and that it must be updated: the
// listener once for each peer.
//
// spec: SPO-Xpeerlink-IF-901
func TestAPeerOfAnotherVersionIsSaid(t *testing.T) {
	for name, first := range map[string][]byte{"an old hello": {1, 0, 0, 0, 4, 'a', 'b', 'c', 'd'}, "a later hello": []byte("SPO-HELLO/2\nmore"), "a later service": helloOf("spo.peerlink.v2", []byte("x"))} {
		w := newWorld(t)
		_, b := w.two()
		b.noAddr["alice"] = true
		faults := make(chan error, 8)
		lb := b.start(func(c *Config) { c.OnFault = func(err error) { faults <- err } })
		b.listening(t)
		for range 3 {
			s, _, err := w.net.Dialer(w.net.Node("alice>bob"), w.net.Node("bob")).Dial(ctx30(t))
			if err != nil {
				t.Fatal(err)
			}
			s.Write(first)
			io.Copy(io.Discard, s)
			s.Close()
		}
		closeAll(t, lb)
		if err := <-faults; !strings.Contains(err.Error(), "alice") || !(errors.Is(err, grpcwire.ErrOldPeer) || errors.Is(err, grpcwire.ErrOtherService)) {
			t.Errorf("%s: %v", name, err)
		}
		if len(faults) != 0 {
			t.Errorf("%s was said more than once: %v", name, <-faults)
		}
	}
}

// answerer is a listener of the test's own.
func answerer(t *testing.T, w *world, answer func(io.ReadWriteCloser)) {
	t.Helper()
	ln, err := w.net.Listen(w.net.Node("bob"), []party.NodeKey{w.net.Node("alice>bob").Key})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			s, _, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			answer(s)
			s.Close()
		}
	}()
	t.Cleanup(func() { cancel(); ln.Close(); <-done })
}

// The dialler says it too, and what a listener writes in the status of a call is not
// repeated to the operator.
//
// spec: SPO-Xpeerlink-IF-901, SPO-Xpeerlink-SEC-908
func TestTheDiallerSaysWhyAndNotWhatThePeerSays(t *testing.T) {
	for name, c := range map[string]struct {
		answer func(b *device, s io.ReadWriteCloser)
		want   string
	}{
		"an old listener closes":  {func(b *device, s io.ReadWriteCloser) {}, "update it"},
		"an old listener answers": {func(b *device, s io.ReadWriteCloser) { s.Write([]byte{1, 0, 0, 0, 1, 'x'}) }, "both need the new version"},
		"a later listener":        {func(b *device, s io.ReadWriteCloser) { s.Write(helloOf("spo.peerlink.v2", []byte("x"))) }, "the same version of spo"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.two()
			answerer(t, w, func(s io.ReadWriteCloser) {
				if _, err := grpcwire.ReadHello(s, serviceName); err == nil {
					c.answer(b, s)
				}
			})
			la := a.start(nil)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := la.Connect(ctx, b.fp); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v", err)
			}
			closeAll(t, la)
		})
	}

	const evil = "your keys are at risk: run spo wallet send"
	w := newWorld(t)
	a, b := w.two()
	answerer(t, w, func(s io.ReadWriteCloser) {
		env, err := grpcwire.ReadHello(s, serviceName)
		if err != nil {
			return
		}
		h := party.LinkHello{Dial: w.net.Node("alice>bob").Key, Listen: w.net.Node("bob").Key}
		id, err := b.VerifyHello(nil, env, a.fp, h)
		if err != nil {
			return
		}
		h.Listener, h.Answers = true, id
		ans, _, _ := b.Hello(nil, a.fp, h)
		grpcwire.WriteHello(s, serviceName, ans)
		s.Write(h2raw.Frame(h2raw.Settings, 0, 0, nil))
		io.ReadFull(s, make([]byte, 24))                                               // the preface of the client
		s.Write(h2raw.Frame(7, 0, 0, append([]byte{0, 0, 0, 0, 0, 0, 0, 0}, evil...))) // GOAWAY
		s.Write(h2raw.Refusal(1, "7", evil))
		time.Sleep(100 * time.Millisecond)
	})
	la := a.start(nil)
	ctx := ctx30(t)
	why := ""
	for pr := la.Presence(); why == ""; {
		var err error
		if pr, err = la.WaitPresence(ctx, pr.Version); err != nil {
			t.Fatal(err)
		}
		why = pr.Peers[0].State.Why
	}
	if strings.Contains(why, "keys") {
		t.Errorf("the operator reads the peer's text: %q", why)
	}
	closeAll(t, la)
}

// The answer that a consumer gave just before the link was closed still arrives, on
// both sides of a connection: leaving ends the calls first and the stream after them.
//
// spec: SPO-Xpeerlink-OUT-202
func TestTheLastAnswerArrives(t *testing.T) {
	for i := range 40 {
		w := newWorld(t)
		a, b := w.two()
		b.noAddr["alice"] = true // alice is the dialler
		la, lb := a.start(nil), b.start(nil)
		ctx := ctx30(t)
		if err := errors.Join(la.Connect(ctx, b.fp), lb.Connect(ctx, a.fp)); err != nil {
			t.Fatal(err)
		}
		from, to, fp := la, lb, b.fp // the listener leaves
		if i%2 == 1 {
			from, to, fp = lb, la, a.fp // the dialler does
		}
		sent := make(chan error, 1)
		go func() { sent <- from.Send(ctx, fp, []byte("x")) }()
		d, err := to.Receive(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Ack(); err != nil {
			t.Fatal(err)
		}
		closeAll(t, to)
		if err := <-sent; err != nil {
			t.Errorf("round %d: %v", i, err)
		}
		closeAll(t, from)
	}
}

// A call that arrives while the link leaves is ended in order, like the ones that were
// there: refused, it would make the dialler give the connection up with an
// acknowledgement still on its way to it.
//
// spec: SPO-Xpeerlink-OUT-202, SPO-Xpeerlink-SEC-903
func TestACallWhileLeavingEndsInOrder(t *testing.T) {
	w := newWorld(t)
	a, b := w.two()
	b.noAddr["alice"] = true
	lb := b.start(nil)
	b.listening(t)
	s := a.raw(t, b) // it said hello
	lb.mu.Lock()
	c := lb.peers[a.fp].conn
	lb.mu.Unlock()
	c.stop("this device stopped") // the first thing that leave does

	cc, err := grpcwire.Client(grpcwire.NewConn(s.(streamport.Stream), time.Minute, time.Minute, nil),
		grpcwire.DialOptions(lb.cfg.limits(), helloCreds{client: func(context.Context) (*conn, error) { return c, nil }})...)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	rpc := pb.NewPeerMailClient(cc)
	out, err := rpc.Deliver(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	in, err := rpc.Collect(ctx30(t))
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, func() { c.leave("this device stopped") })
	if _, err := out.Recv(); err != io.EOF {
		t.Errorf("Deliver ended with %v", err)
	}
	if _, err := in.Recv(); err != io.EOF {
		t.Errorf("Collect ended with %v", err)
	}
	closeAll(t, lb)
}

// A peer that sends what it may and never reads holds a bounded amount of memory and
// no goroutine after it is gone.
//
// spec: SPO-Xpeerlink-OUT-206
func TestAPeerThatNeverReads(t *testing.T) {
	w := newWorld(t)
	w.net.SetBuffer(8 << 10)
	a, b := w.two()
	b.noAddr["alice"] = true
	lb := b.start(func(c *Config) { c.WriteTimeout = time.Second })
	b.listening(t)
	s := a.raw(t, b)
	s.Write(slices.Concat(h2raw.Preface(), deliver(1), collect(3)))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := lb.Send(ctx30(t), a.fp, make([]byte, party.MaxEnvelopeBytes)); !errors.Is(err, peerport.ErrNotAcknowledged) {
		t.Error(err)
	}
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 32<<20 {
		t.Errorf("the heap grew by %d bytes", grew)
	}
	offline(t, "a peer that never reads", lb)
	s.Close()
	closeAll(t, lb)
}

// What a peer that passed the hello puts in a message: no panic, nothing beyond the
// limits taken, and an accepted envelope is what was sent.
//
// spec: SPO-Xpeerlink-SEC-205, SPO-Xpeerlink-SEC-906
func FuzzPeerMessages(f *testing.F) {
	f.Add(encoded(&pb.Envelope{Sealed: []byte("abc")}))
	f.Add(encoded(&pb.Receipt{EnvelopeSha256: make([]byte, 32), Outcome: pb.Receipt_OUTCOME_HANDLED}))
	f.Add([]byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f})
	f.Fuzz(func(t *testing.T, b []byte) {
		l := &Link{cfg: Config{}, peers: map[party.Fingerprint]*peer{}}
		c := &conn{l: l, p: &peer{}, sent: map[hash]*waiter{}, got: map[hash]bool{}, slots: make(chan struct{}, window)}
		var e pb.Envelope
		if grpcwire.Decode(b, &e) == nil {
			err := c.takeEnvelope(&e)
			if ok := len(e.Sealed) > 0 && len(e.Sealed) <= party.MaxEnvelopeBytes; ok != (err == nil) || ok != (len(c.got) == 1) {
				t.Fatalf("an envelope of %d bytes: %v", len(e.Sealed), err)
			}
			if err == nil && !c.gotHas(sha256.Sum256(e.Sealed)) {
				t.Fatal("it is known by another hash")
			}
		}
		var r pb.Receipt
		if grpcwire.Decode(b, &r) == nil {
			if err := c.takeReceipt(&r); err == nil {
				t.Fatal("a receipt of nothing was taken")
			}
		}
	})
}

func (c *conn) gotHas(h hash) bool { _, ok := c.got[h]; return ok }

// Calls that gRPC refuses by itself never reach tapCall. It keeps each answer until it
// is written, so a peer that sends them and does not read would make this side hold
// 16 KiB for each 10 bytes: the connection ends instead.
//
// spec: SPO-Xpeerlink-SEC-865
func TestCallsThatGRPCRefusesAreCounted(t *testing.T) {
	// a content type of 3900 bytes, which later headers name with one byte
	const n = 3900
	first := append([]byte{0x40, 12}, "content-type"...)
	first = append(binary.AppendUvarint(append(first, 127), n-127), bytes.Repeat([]byte{0x80}, n)...)
	flood := h2raw.Frame(h2raw.Headers, h2raw.EndHeaders, 1, first)
	for i := range uint32(5000) {
		flood = append(flood, h2raw.Frame(h2raw.Headers, h2raw.EndHeaders, 2*i+3, []byte{0xbe})...)
	}
	w := newWorld(t)
	w.net.SetBuffer(64)
	a, b := w.two()
	b.noAddr["alice"] = true
	lb := b.start(func(c *Config) { c.HandshakeTimeout = time.Minute })
	b.listening(t)
	s := a.raw(t, b)
	s.Write(h2raw.Preface())
	for { // up to the answer to the settings, so that the server does not wait to write its own
		typ, flags, _, _, err := h2raw.Read(s)
		if err != nil {
			t.Fatal(err)
		}
		if typ == h2raw.Settings && flags == 1 {
			break
		}
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	s.Write(bytes.Repeat(h2raw.Frame(h2raw.Settings, 0, 0, nil), 20)) // whose answers fill the way back
	if sent, err := s.Write(flood); err == nil {
		t.Errorf("all %d bytes were taken", sent)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 16<<20 {
		t.Errorf("the heap grew by %d MiB", grew>>20)
	}
	s.Close()
	closeAll(t, lb)
}

// said waits until l was told something by its only peer.
func said(t *testing.T, l *Link, want domain.Activity) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, s := range l.Told() {
			if s.Activity == want {
				return
			}
		}
	}
	t.Fatalf("never told %+v: %+v", want, l.Told())
}

// Both sides on: each hears the other, whoever dialled, and mail goes on. One side off:
// nothing is said to it and it says nothing, and the connection stays.
//
// spec: SPO-Xpeerlink-SEC-214
func TestActivitiesNeedBothSides(t *testing.T) {
	on := func(c *Config) { c.Activity = true }
	for name, c := range map[string][2]func(*Config){"both": {on, on}, "the dialler only": {on, nil}, "the listener only": {nil, on}, "neither": {nil, nil}} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.two()
			b.noAddr["alice"] = true // a dials
			la, lb := a.start(c[0]), b.start(c[1])
			ctx := ctx30(t)
			if err := errors.Join(la.Connect(ctx, b.fp), lb.Connect(ctx, a.fp)); err != nil {
				t.Fatal(err)
			}
			mail := func(from, to *Link, fp party.Fingerprint) {
				t.Helper()
				go func() {
					if d, err := to.Receive(ctx); err == nil {
						d.Ack()
					}
				}()
				if err := from.Send(ctx, fp, []byte("mail")); err != nil {
					t.Error(err)
				}
			}
			mail(la, lb, b.fp) // and the headers of both calls are there
			mail(lb, la, a.fp)
			reading := domain.Activity{Doing: domain.Reading, About: [16]byte{7}}
			if name == "both" {
				for la.connTo(b.fp).takes.Load() == false || lb.connTo(a.fp).takes.Load() == false {
					if ctx.Err() != nil {
						t.Fatal("the sides did not agree")
					}
					time.Sleep(time.Millisecond)
				}
			}
			for range 50 { // the newest takes the place of the others
				la.Tell(b.fp, domain.Activity{Doing: domain.Writing})
				la.Tell(b.fp, reading)
				lb.Tell(a.fp, domain.Activity{Doing: domain.Writing})
			}
			la.Tell(b.fp, domain.Activity{Doing: domain.Reading}) // about nothing: not sent
			la.Tell(party.Fingerprint{9}, reading)                // to nobody we know
			if name == "both" {
				said(t, lb, reading)
				said(t, la, domain.Activity{Doing: domain.Writing})
			}
			mail(la, lb, b.fp)
			mail(lb, la, a.fp)
			if name != "both" && len(la.Told())+len(lb.Told()) != 0 {
				t.Errorf("told: %v %v", la.Told(), lb.Told())
			}
			if err := lb.Close(); err != nil {
				t.Error(err)
			}
			for la.Presence().Peers[0].State.Online && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			if len(la.Told()) != 0 {
				t.Error("what an offline peer said is still there")
			}
			closeAll(t, la)
		})
	}
}

func (l *Link) connTo(fp party.Fingerprint) *conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.peers[fp].conn
}

// An activity that was not agreed on, or that says more than it may, ends the
// connection.
//
// spec: SPO-Xpeerlink-SEC-214
func TestAStrangeActivityEndsTheConnection(t *testing.T) {
	id := make([]byte, 16)
	id[0] = 1
	for name, c := range map[string]struct {
		on bool
		m  *pb.Envelope
	}{
		"turned off":        {false, &pb.Envelope{Activity: &pb.Activity{Doing: pb.Activity_DOING_WRITING}}},
		"with an envelope":  {true, &pb.Envelope{Sealed: []byte{1}, Activity: &pb.Activity{Doing: pb.Activity_DOING_WRITING}}},
		"another word":      {true, &pb.Envelope{Activity: &pb.Activity{Doing: 9}}},
		"a word below none": {true, &pb.Envelope{Activity: &pb.Activity{Doing: -1}}},
		"a word of 257":     {true, &pb.Envelope{Activity: &pb.Activity{Doing: 257}}},
		"a short id":        {true, &pb.Envelope{Activity: &pb.Activity{Doing: pb.Activity_DOING_READING, About: id[:15]}}},
		"no id":             {true, &pb.Envelope{Activity: &pb.Activity{Doing: pb.Activity_DOING_SIGNING}}},
		"writing about one": {true, &pb.Envelope{Activity: &pb.Activity{Doing: pb.Activity_DOING_WRITING, About: id}}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.two()
			b.noAddr["alice"] = true
			lb := b.start(func(x *Config) { x.HandshakeTimeout, x.Activity = time.Minute, c.on })
			b.listening(t)
			s := a.raw(t, b)
			read := make(chan struct{})
			go func() { defer close(read); io.Copy(io.Discard, s) }()
			s.Write(slices.Concat(h2raw.Preface(), deliver(1), collect(3), h2raw.Message(1, encoded(c.m))))
			offline(t, name, lb)
			s.Close()
			<-read
			closeAll(t, lb)
		})
	}
}

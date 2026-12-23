package multiparty

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/tailcfg"

	engine "github.com/mochipool/workbench/spo/internal/adapters/peerlink"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/peertunnel"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport/peerporttest"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// peer is a device of the peer link over the real adapters: its own store,
// identity and node key, and tailcat engines over a DERP server in this process.
type peer struct {
	*partyrig.Workspace
	t    *testing.T
	node party.NodeKey
	tun  peertunnel.Tunnel
	app  peerlink.Service
}

func newPeer(t *testing.T, name string, clock *partyrig.Clock, reg *tailcfg.DERPRegion) *peer {
	t.Helper()
	k, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	return newPeerWithKey(t, name, clock, reg, k)
}

func newPeerWithKey(t *testing.T, name string, clock *partyrig.Clock, reg *tailcfg.DERPRegion, k *secret.Buffer) *peer {
	t.Helper()
	psk, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Destroy()
	pub, err := tailcat.PublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	w := partyrig.NewWithNode(t, name, clock, partyrig.NewChain(clock.Now()), &pub)
	p := &peer{Workspace: w, t: t, node: pub, tun: peertunnel.New(peertunnel.Config{Vault: w.Store, Region: reg, Logf: quiet})}
	p.app = peerlink.Service{Store: w.Store, Parties: w.Registry, Replay: w.Replay, Kit: w.Kit, Clock: clock, Guard: secret.TryTake, CheckAddress: peertunnel.CheckAddress}
	p.put(ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}, k)
	p.put(ports.NamedRef{Name: "local", Kind: ports.TailcatPSK}, psk)
	a, err := p.tun.NewAddress(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Destroy()
	p.put(peerport.OwnAddress, a)
	return p
}

func (p *peer) put(ref ports.NamedRef, b *secret.Buffer) {
	p.t.Helper()
	if err := p.Store.Update(ctx, func(w ports.NamedWriter) error { return w.PutSecret(ref, b) }); err != nil {
		p.t.Fatal(err)
	}
}

func (p *peer) address() *secret.Buffer {
	p.t.Helper()
	b, err := p.Store.Open(ctx, peerport.OwnAddress)
	if err != nil {
		p.t.Fatal(err)
	}
	return b
}

func (p *peer) enrol(o *peer) {
	p.Enroll(o.Workspace, o.Name, []party.Role{party.RoleSigner}, nil)
}

// card is p's link card for the party it enrolled as name.
func (p *peer) card(name string) []byte {
	p.t.Helper()
	to, err := p.app.Peer(ctx, name)
	if err != nil {
		p.t.Fatal(err)
	}
	dial, err := p.tun.DialKey(*to.Identity.Node)
	if err != nil {
		p.t.Fatal(err)
	}
	a := p.address()
	defer a.Destroy()
	f, err := p.app.ExportCard(ctx, &to, peerlink.CardContent{Address: a}, dial)
	if err != nil {
		p.t.Fatal(err)
	}
	return f
}

func meet(t *testing.T, a, b *peer) {
	t.Helper()
	a.enrol(b)
	b.enrol(a)
	if _, err := b.app.ImportCard(ctx, a.card(b.Name)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.app.ImportCard(ctx, b.card(a.Name)); err != nil {
		t.Fatal(err)
	}
}

func (p *peer) start() *engine.Link {
	p.t.Helper()
	l, err := engine.Start(ctx, engine.Config{Directory: p.app, Tunnel: p.tun, OnFault: func(err error) { p.t.Logf("%s: %v", p.Name, err) }})
	if err != nil {
		p.t.Fatal(err)
	}
	return l
}

func minutes(t *testing.T, n int) context.Context {
	c, cancel := context.WithTimeout(ctx, time.Duration(n)*time.Minute)
	t.Cleanup(cancel)
	return c
}

func newClock() *partyrig.Clock { return partyrig.NewClock(time.Unix(1_800_000_000, 0).UTC()) }

// The contract of the port over real tailcat engines, with the application's own
// Hellos, registry and secret records.
//
// spec: SPO-Xpeerlink-IF-201, SPO-Xpeerlink-OUT-202, SPO-Xpeerlink-OUT-203
func TestPeerLinkContractOverTailcat(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: builds two tunnels for every case of the contract")
	}
	reg := relay(t)
	peerporttest.Run(t, func(t *testing.T) peerporttest.Pair {
		c := newClock()
		a, b := newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg)
		meet(t, a, b)
		return peerporttest.Pair{A: a.start(), B: b.start(), FpA: a.Identity.Fingerprint, FpB: b.Identity.Fingerprint}
	})
}

// Three enrolled devices reach each other in every direction at once. A fourth,
// which enrolled one of them and even holds its address, but which that one never
// enrolled, does not connect. A revoked one is cut off and stays out, and the
// others go on.
//
// spec: SPO-Xpeerlink-INV-205, SPO-Xpeerlink-INV-203, SPO-Xpeerlink-SEC-203, SPO-Xpeerlink-SEC-204
func TestPeerLinkThreePeersAStrangerAndARevocation(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two dials that must run into their time limit")
	}
	t.Parallel()
	reg, c := relay(t), newClock()
	ps := []*peer{newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg), newPeer(t, "carol", c, reg)}
	meet(t, ps[0], ps[1])
	meet(t, ps[0], ps[2])
	meet(t, ps[1], ps[2])
	mallory := newPeer(t, "mallory", c, reg)
	mallory.enrol(ps[0])
	stolen := ps[0].address()
	mallory.put(peerport.PeerAddress("alice"), stolen)
	stolen.Destroy()

	links := make([]*engine.Link, 3)
	for i, p := range ps {
		links[i] = p.start()
	}
	ml := mallory.start()
	long := minutes(t, 5)
	for _, l := range links {
		go func() {
			for {
				d, err := l.Receive(long)
				if err != nil {
					return
				}
				d.Ack()
			}
		}()
	}
	exchange := func(who ...int) {
		t.Helper()
		var wg sync.WaitGroup
		for _, i := range who {
			for _, j := range who {
				if i == j {
					continue
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					to := ps[j].Identity.Fingerprint
					for {
						err := links[i].Connect(long, to)
						if err == nil {
							err = links[i].Send(long, to, []byte(ps[i].Name+" to "+ps[j].Name))
						}
						if err == nil {
							return
						}
						if long.Err() != nil {
							t.Errorf("%s to %s: %v", ps[i].Name, ps[j].Name, err)
							return
						}
					}
				}()
			}
		}
		wg.Wait()
	}
	exchange(0, 1, 2)
	short, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if err := ml.Connect(short, ps[0].Identity.Fingerprint); err == nil {
		t.Error("a device that alice did not enrol connected to her")
	}

	ps[0].Revoke("carol")
	if err := links[0].Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := links[0].Send(ctx, ps[2].Identity.Fingerprint, []byte("x")); !errors.Is(err, envelopeport.ErrNoRoute) {
		t.Errorf("to a revoked party: %v", err)
	}
	exchange(0, 1)
	exchange(1, 2)
	// Alice's side of the connection is gone when Refresh returns. Her reset tells
	// carol, but her listener is rebuilt behind it and the reset can be lost with the
	// old tunnel: carol then learns it from the silence, after 45 s (Config.Silence).
	// From then on carol stays out, whatever she dials.
	sees := func(pr peerport.Presence) peerport.Peer {
		if pr.Peers[0].Name != "alice" {
			t.Fatalf("carol's first peer is %+v", pr.Peers[0])
		}
		return pr.Peers[0]
	}
	notice, cancel2 := context.WithTimeout(ctx, time.Minute)
	defer cancel2()
	pr := links[2].Presence()
	for sees(pr).State.Online {
		var err error
		if pr, err = links[2].WaitPresence(notice, pr.Version); err != nil {
			t.Fatalf("the revoked party still sees %+v: %v", sees(pr), err)
		}
	}
	again, cancel3 := context.WithTimeout(ctx, 12*time.Second)
	defer cancel3()
	for {
		var err error
		pr, err = links[2].WaitPresence(again, pr.Version)
		if sees(pr).State.Online {
			t.Fatalf("the revoked party got in again: %+v", sees(pr))
		}
		if err != nil {
			break
		}
	}
	for _, l := range append(links, ml) {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}
}

// What the node key of a device gives a thief: with it he computes the key under which
// the device dials each peer, and he passes a peer's tunnel under that name. It is
// not enough: the Hello has to be signed by the identity, so he is nobody there, and
// the refusal is recorded.
//
// spec: SPO-Xpeerlink-INV-206, SPO-Xpeerlink-SEC-202
func TestReviewADialKeyAloneAdmitsNobody(t *testing.T) {
	reg, c := relay(t), newClock()
	alice, bob := newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg)
	meet(t, alice, bob)
	node, err := alice.Store.Open(ctx, ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Destroy()
	thief := newPeerWithKey(t, "thief", c, reg, node)
	key, err := thief.tun.DialKey(bob.node)
	if admitted, aerr := bob.tun.PeerDialKey(alice.node); err != nil || aerr != nil || key != admitted {
		t.Fatalf("the thief does not dial under the name of alice: %v %v", err, aerr)
	}
	thief.enrol(bob)
	addr := bob.address()
	thief.put(peerport.PeerAddress("bob"), addr)
	addr.Destroy()

	refused := func() (n int) { // a sender nobody enrolled is noise, with no name to it
		if err := bob.Store.View(ctx, func(r ports.NamedReader) error {
			ring, _, err := parties.Noise(r)
			for _, e := range ring {
				if e.Kind == "link-hello-refused" {
					n++
				}
			}
			return err
		}); err != nil {
			t.Error(err)
		}
		return n
	}
	lb, lt := bob.start(), thief.start()
	defer lb.Close()
	defer lt.Close()
	short, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	go func() { // enough once bob refused one
		for short.Err() == nil && refused() == 0 {
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
	}()
	if err := lt.Connect(short, bob.Identity.Fingerprint); err == nil {
		t.Error("the thief is connected")
	}
	if refused() == 0 {
		t.Error("the thief's Hello did not reach bob, or its refusal was not recorded")
	}
	for _, p := range lb.Presence().Peers {
		if p.State.Online {
			t.Errorf("bob takes the thief for %s", p.Name)
		}
	}
}

// A party that has only the address of an old invitation can dial once its card is
// imported on the other side; and a device that restarts is found again under the
// same address.
//
// spec: SPO-Xpeerlink-IF-204, SPO-Xpeerlink-IF-203, SPO-Xpeerlink-INV-201
func TestPeerLinkFromAnOldInvitationAndAfterARestart(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: a device restarts, and a dial into it can be lost until the next try")
	}
	reg, c := relay(t), newClock()
	coord, bob := newPeer(t, "coord", c, reg), newPeer(t, "bob", c, reg)
	coord.enrol(bob)
	bob.enrol(coord)
	a := coord.address()
	bob.put(ports.NamedRef{Name: "coord", Kind: ports.TailcatAddr}, a) // what OnInvite stores
	a.Destroy()
	if _, err := coord.app.ImportCard(ctx, bob.card("coord")); err != nil {
		t.Fatal(err)
	}
	if err := coord.Store.Update(ctx, func(w ports.NamedWriter) error { return w.Delete(peerport.PeerAddress("bob")) }); err != nil {
		t.Fatal(err) // so that only bob can dial
	}
	bl := bob.start()
	for range 2 {
		cl := coord.start()
		if err := cl.Connect(minutes(t, 3), bob.Identity.Fingerprint); err != nil {
			t.Fatal(err)
		}
		if err := cl.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := bl.Close(); err != nil {
		t.Fatal(err)
	}
}

// ---- cards and hellos --------------------------------------------------------

// spec: SPO-Xpeerlink-PRE-202, SPO-Xpeerlink-OUT-201
func TestLinkCardRefusals(t *testing.T) {
	reg, c := relay(t), newClock()
	a, b, x := newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg), newPeer(t, "carol", c, reg)
	for _, p := range []*peer{b, x} {
		a.enrol(p)
		p.enrol(a)
	}
	b.enrol(x)
	forBob := a.card("bob")
	if _, err := x.app.ImportCard(ctx, forBob); err == nil {
		t.Error("carol opened a card made for bob")
	}
	secretText := ""
	addr := a.address()
	defer addr.Destroy()
	addr.Use(func(raw []byte) error { secretText = string(raw); return nil })
	if strings.Contains(string(forBob), secretText) {
		t.Error("the address is in the card file in clear")
	}
	if _, err := x.app.ImportCard(ctx, []byte("{}")); !errors.Is(err, peerlink.ErrNotCard) {
		t.Error(err)
	}
	if _, err := b.app.ImportCard(ctx, x.card("alice")); err == nil { // carol's card, but for alice
		t.Error("bob opened a card made for alice")
	}

	// the document in a card file is who the operator takes the card to be from: a
	// file of alice around carol's own card is no card of alice, and links nobody
	x.enrol(b)
	var carols struct{ Card []byte }
	if err := json.Unmarshal(x.card("bob"), &carols); err != nil {
		t.Fatal(err)
	}
	mixed := boundTo(t, forBob, carols.Card)
	if p, err := b.app.ImportCard(ctx, mixed); err == nil {
		t.Errorf("a card file of alice linked %s", p.Name)
	}
	if p, err := b.app.Peer(ctx, "carol"); err != nil || p.Link != nil {
		t.Errorf("carol is linked by a file that shows alice's identity: %v", err)
	}

	// alice makes a newer card; bob takes the newer one, then not the older, and no
	// card twice
	c.Advance(time.Minute)
	newer := a.card("bob")
	if p, err := b.app.ImportCard(ctx, newer); err != nil || p.Link == nil {
		t.Fatal(err)
	}
	for _, old := range [][]byte{forBob, newer} {
		if _, err := b.app.ImportCard(ctx, old); !errors.Is(err, party.ErrOldCard) {
			t.Errorf("an old card: %v", err)
		}
	}
	// a card is not good for ever
	late := a.card("carol")
	c.Advance(party.MaxCardLifetime + time.Second)
	if _, err := x.app.ImportCard(ctx, late); err == nil {
		t.Error("an expired card was imported")
	}

	// what an enrolled but dishonest party puts into its card
	seal := func(card party.LinkCard) []byte {
		return boundTo(t, a.card("bob"), partyrig.Seal(t, a.Workspace, b.Workspace, card, time.Hour))
	}
	good, _ := a.tun.DialKey(b.node)
	carolsDial, _ := x.tun.DialKey(b.node)
	if _, err := x.app.Peer(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.app.ImportCard(ctx, x.card("bob")); err != nil {
		t.Fatal(err)
	}
	other := x.address()
	defer other.Destroy()
	var othersAddr string
	other.Use(func(raw []byte) error { othersAddr = string(raw); return nil })
	for name, bad := range map[string]party.LinkCard{
		"another listen key":     {Address: secretText, Node: x.node, Dial: good},
		"an address of another":  {Address: othersAddr, Node: a.node, Dial: good},
		"no address":             {Address: "nonsense", Node: a.node, Dial: good},
		"the dial key of carol":  {Address: secretText, Node: a.node, Dial: carolsDial},
		"the listen key of bob":  {Address: secretText, Node: a.node, Dial: b.node},
		"the listen key of hers": {Address: secretText, Node: a.node, Dial: x.node},
	} {
		c.Advance(time.Minute)
		if _, err := b.app.ImportCard(ctx, seal(bad)); err == nil {
			t.Errorf("a card with %s was imported", name)
		} else if errors.Is(err, party.ErrCardSignature) || errors.Is(err, peerlink.ErrNotCard) {
			t.Errorf("a card with %s was refused for the file: %v", name, err)
		} else {
			t.Log(name, err)
		}
	}
	if es := b.Events(); strings.Contains(sprint(es), secretText) || strings.Contains(sprint(es), othersAddr) {
		t.Error("an address is in the event log")
	}
}

// A Hello is good once, for one tunnel, from one party, for five minutes; a
// refusal is recorded; and no Hello or card does anything as mail.
//
// spec: SPO-Xpeerlink-SEC-202
func TestLinkHelloRefusals(t *testing.T) {
	reg, c := relay(t), newClock()
	a, b, x := newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg), newPeer(t, "carol", c, reg)
	for _, p := range []*peer{a, x} {
		b.enrol(p)
		p.enrol(b)
	}
	fa, fb, fx := a.Identity.Fingerprint, b.Identity.Fingerprint, x.Identity.Fingerprint
	dial, _ := a.tun.DialKey(b.node)
	h := party.LinkHello{Dial: dial, Listen: b.node}
	hello := func() []byte {
		e, _, err := a.app.Hello(ctx, fb, h)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := hello()
	id, err := b.app.VerifyHello(ctx, e, fa, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.app.VerifyHello(ctx, e, fa, h); err == nil {
		t.Error("a Hello was accepted twice")
	}
	other := h
	other.Dial[0] ^= 1
	if _, err := b.app.VerifyHello(ctx, hello(), fa, other); err == nil {
		t.Error("a Hello for another tunnel was accepted")
	}
	if _, err := b.app.VerifyHello(ctx, hello(), fx, h); err == nil {
		t.Error("alice's Hello was accepted on carol's tunnel")
	}
	long := partyrig.Seal(t, a.Workspace, b.Workspace, h, time.Hour)
	if _, err := b.app.VerifyHello(ctx, long, fa, h); err == nil {
		t.Error("a Hello good for an hour was accepted")
	}
	late := hello()
	c.Advance(party.MaxHelloLifetime + time.Second)
	if _, err := b.app.VerifyHello(ctx, late, fa, h); err == nil {
		t.Error("an expired Hello was accepted")
	}
	// the answer is bound to the question
	ans := party.LinkHello{Listener: true, Dial: dial, Listen: b.node, Answers: id}
	reply, _, err := b.app.Hello(ctx, fa, ans)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.app.VerifyHello(ctx, reply, fb, ans); err != nil {
		t.Error(err)
	}
	wrong := ans
	wrong.Answers[0] ^= 1
	if _, err := a.app.VerifyHello(ctx, reply, fb, wrong); err == nil {
		t.Error("an answer to another question was accepted")
	}
	if !b.HasEvent("link-hello-refused", "") {
		t.Error("no refusal was recorded")
	}
	// neither message does anything when it arrives as an envelope
	for _, body := range []party.Body{h, party.LinkCard{Address: "tcx", Node: a.node, Dial: dial}} {
		env := partyrig.Received(partyrig.Seal(t, a.Workspace, b.Workspace, body, time.Minute), envelopeport.ViaNetwork)
		for role, hd := range map[string]interface {
			Handle(context.Context, envelopeport.Received) (multisig.Handled, error)
		}{"signer": b.Signer(), "coordinator": b.Coordinator()} {
			if got, err := hd.Handle(ctx, env); err != nil || !got.Refused {
				t.Errorf("the %s took a %s: %+v %v", role, body.Type(), got, err)
			}
		}
	}
	b.Revoke("alice")
	if _, err := b.app.VerifyHello(ctx, hello(), fa, h); err == nil {
		t.Error("a revoked party's Hello was accepted")
	}
	if _, _, err := b.app.Hello(ctx, fa, ans); !errors.Is(err, peerlink.ErrNotPeer) {
		t.Error(err)
	}
}

// The other side's rotation of its identity needs no new card: the node keys do
// not change. A revocation forgets the address.
//
// spec: SPO-Xpeerlink-INV-204, SPO-Xpeerlink-SEC-204
func TestLinkCardsOutliveARotationAndNotARevocation(t *testing.T) {
	reg, c := relay(t), newClock()
	a, b := newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg)
	meet(t, a, b)
	before, err := b.app.Roster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := a.Rotate("alice, new identity")
	pipe := partyrig.NewPipe(envelopeport.ViaFile)
	if _, err := a.Outbox().Flush(ctx, pipe.Transport()); err != nil {
		t.Fatal(err)
	}
	for _, env := range pipe.Take() {
		if h, err := b.Coordinator().Handle(ctx, partyrig.Received(env, envelopeport.ViaFile)); err != nil || h.Refused {
			t.Fatalf("%+v %v", h, err)
		}
	}
	if _, err := b.Node().AcceptRotation(ctx, "alice", party.RotationAcceptance{Confirmation: done.New.String()[:19], CarryScope: true}); err != nil {
		t.Fatal(err)
	}
	after, err := b.app.Roster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Peers) != 1 || after.Peers[0].Dial != before.Peers[0].Dial || !after.Peers[0].HasAddress || after.Peers[0].Party != done.New {
		t.Fatalf("%+v", after)
	}
	if _, err := (parties.Revoke{Store: a.Store, Registry: a.Registry, Clock: c, Hooks: []func(ports.NamedWriter, party.Party) error{peerlink.OnRevoke}}).Run(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store.Open(ctx, peerport.PeerAddress("bob")); !errors.Is(err, ports.ErrNotFound) {
		t.Errorf("the address of a revoked party: %v", err)
	}
	if r, err := a.app.Roster(ctx); err != nil || len(r.Peers) != 0 {
		t.Errorf("%+v %v", r, err)
	}
}

// newKeys is what `spo party rotate --tailcat` makes: another node key, shared key
// and address, and the keys the linked peers will dial this device under.
func (p *peer) newKeys() peerlink.NewKeys {
	p.t.Helper()
	must := func(b *secret.Buffer, err error) *secret.Buffer {
		p.t.Helper()
		if err != nil {
			p.t.Fatal(err)
		}
		p.t.Cleanup(b.Destroy)
		return b
	}
	k := peerlink.NewKeys{NodeKey: must(tailcat.NewKey()), PSK: must(tailcat.NewKey()), PeerDials: map[party.Fingerprint]party.NodeKey{}}
	pub, err := tailcat.PublicKey(k.NodeKey)
	if err != nil {
		p.t.Fatal(err)
	}
	k.Node = pub
	fresh := p.tun.WithNode(k.NodeKey)
	k.Address = must(fresh.NewAddress(ctx, k.PSK))
	r, err := p.app.Roster(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, q := range r.Peers {
		if k.PeerDials[q.Party], err = fresh.PeerDialKey(q.Listen); err != nil {
			p.t.Fatal(err)
		}
	}
	return k
}

func (p *peer) linkKeys() partyport.PeerMover {
	return peerlink.Mover{Dial: p.tun.PeerDialKey, Check: peertunnel.CheckAddress, Guard: secret.TryTake, Open: p.Store.Open}
}

// copied is a stolen copy of some records of a workspace.
type copied map[ports.NamedRef][]byte

func (c copied) Open(_ context.Context, ref ports.NamedRef) (*secret.Buffer, error) {
	b, ok := c[ref]
	if !ok {
		return nil, ports.ErrNotFound
	}
	return secret.TryTake(append([]byte(nil), b...))
}

func (p *peer) steal(refs ...ports.NamedRef) copied {
	p.t.Helper()
	c := copied{}
	for _, ref := range refs {
		b, err := p.Store.Open(ctx, ref)
		if err != nil {
			p.t.Fatal(err)
		}
		b.Use(func(x []byte) error { c[ref] = append([]byte(nil), x...); return nil })
		b.Destroy()
	}
	return c
}

// alice's node key was stolen. She rotates with a new one while her link runs: her
// own listener is restarted under it at once, and whoever dials with the old address
// does not get in. The thief still passes bob's tunnel until bob accepts the
// rotation. From then on he does not, and the two devices meet without new cards.
//
// spec: SPO-Xpeerlink-INV-208, SPO-Xparty-INV-107
func TestANewNodeKeyEndsTheOldOne(t *testing.T) {
	if testing.Short() {
		t.Skip("long: two dials that must run into their time limit")
	}
	t.Parallel()
	reg, c := relay(t), newClock()
	a, b := newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg)
	meet(t, a, b)
	local := ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}
	thief := peertunnel.New(peertunnel.Config{Vault: a.steal(local, peerport.PeerAddress("bob")), Region: reg, Logf: quiet})
	stale := peertunnel.New(peertunnel.Config{Vault: b.steal(local, peerport.PeerAddress("alice")), Region: reg, Logf: quiet})
	oldNode := a.node
	dial := func(tun peertunnel.Tunnel, to peerport.RosterPeer, limit time.Duration) error {
		t.Helper()
		d, err := tun.Dialer(ctx, to)
		if err != nil {
			t.Fatal(err)
		}
		defer d.CloseWithin(30 * time.Second)
		short, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		s, _, err := d.Dial(short)
		if err == nil {
			s.Close()
		}
		return err
	}
	long := minutes(t, 5)
	la, lb := a.start(), b.start()
	defer la.Close()
	bClosed := false
	defer func() {
		if !bClosed {
			lb.Close()
		}
	}()
	connect := func(l *engine.Link, to party.Fingerprint) {
		t.Helper()
		for l.Connect(long, to) != nil {
			if long.Err() != nil {
				t.Fatal("they do not meet")
			}
		}
	}
	connect(la, b.Identity.Fingerprint)

	keys := a.newKeys()
	done, err := a.Node().RotateWith(ctx, partyport.RotateRequest{NewNode: &keys.Node, Address: keys.Address}, nil, func(w ports.NamedWriter, _, _ party.Fingerprint) error {
		return keys.Store(w, a.Registry)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := la.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	// bob's own link would answer for his node key: it is off while a copy of it dials
	if err := lb.Close(); err != nil {
		t.Fatal(err)
	}
	bClosed = true
	if err := dial(stale, peerport.RosterPeer{Name: "alice", Listen: oldNode}, 10*time.Second); err == nil {
		t.Error("alice's old address still opens a tunnel of her device")
	}
	lb, bClosed = b.start(), false
	bob := peerport.RosterPeer{Name: "bob", Listen: b.node}
	if err := dial(thief, bob, time.Minute); err != nil {
		t.Fatalf("the control: before bob accepts, the old key passes his tunnel: %v", err)
	}

	pipe := partyrig.NewPipe(envelopeport.ViaFile)
	if _, err := a.Outbox().Flush(ctx, pipe.Transport()); err != nil {
		t.Fatal(err)
	}
	co := b.Coordinator()
	co.Link = b.linkKeys()
	for _, env := range pipe.Take() {
		if h, err := co.Handle(ctx, partyrig.Received(env, envelopeport.ViaFile)); err != nil || h.Refused {
			t.Fatalf("%+v %v", h, err)
		}
	}
	res, err := co.AcceptRotation(ctx, "alice", party.RotationAcceptance{Confirmation: done.New.String()[:19]})
	if err != nil || !res.NewNode || !res.Reachable || res.AddressErr != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if err := lb.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := dial(thief, bob, 10*time.Second); err == nil {
		t.Error("the replaced node key still passes bob's tunnel")
	}
	connect(la, b.Identity.Fingerprint)
	connect(lb, done.New)
	if ok, err := exists(b, peerport.AnnouncedAddress(done.Old)); err != nil || ok {
		t.Errorf("the announced address is kept: %v %v", ok, err)
	}
}

func exists(p *peer, ref ports.NamedRef) (ok bool, err error) {
	err = p.Store.View(ctx, func(r ports.NamedReader) error { ok, err = r.Exists(ref); return err })
	return ok, err
}

// What becomes of an announced address: an address that leads to another key is not
// used and the rotation is accepted without it; a rejection, a revocation and a
// newer announcement drop it; and the node key of the recipient itself is refused.
//
// spec: SPO-Xpeerlink-INV-208
func TestAnnouncedAddresses(t *testing.T) {
	reg, c := relay(t), newClock()
	scene := func(t *testing.T, change func(a, b *peer, k *peerlink.NewKeys)) (a, b *peer, co multisig.Coordinator, done multisig.RotationDone) {
		a, b = newPeer(t, "alice", c, reg), newPeer(t, "bob", c, reg)
		meet(t, a, b)
		keys := a.newKeys()
		if change != nil {
			change(a, b, &keys)
		}
		var err error
		if done, err = a.Node().RotateWith(ctx, partyport.RotateRequest{NewNode: &keys.Node, Address: keys.Address}, nil); err != nil {
			t.Fatal(err)
		}
		pipe := partyrig.NewPipe(envelopeport.ViaFile)
		if _, err := a.Outbox().Flush(ctx, pipe.Transport()); err != nil {
			t.Fatal(err)
		}
		co = b.Coordinator()
		co.Link = b.linkKeys()
		for _, env := range pipe.Take() {
			if h, err := co.Handle(ctx, partyrig.Received(env, envelopeport.ViaFile)); err != nil || h.Refused {
				t.Fatalf("%+v %v", h, err)
			}
		}
		if ok, _ := exists(b, peerport.AnnouncedAddress(done.Old)); !ok {
			t.Fatal("the address does not wait")
		}
		return a, b, co, done
	}
	accept := func(co multisig.Coordinator, d multisig.RotationDone) (multisig.RotationAccepted, error) {
		return co.AcceptRotation(ctx, "alice", party.RotationAcceptance{Confirmation: d.New.String()[:19]})
	}
	t.Run("another key", func(t *testing.T) {
		_, b, co, done := scene(t, func(a, _ *peer, k *peerlink.NewKeys) { k.Address = a.address() })
		res, err := accept(co, done)
		if err != nil || !res.NewNode || res.Reachable || res.AddressErr == nil || res.Party.Link != nil {
			t.Fatalf("%+v %v", res, err)
		}
		for _, ref := range []ports.NamedRef{peerport.PeerAddress("alice"), peerport.AnnouncedAddress(done.Old)} {
			if ok, _ := exists(b, ref); ok {
				t.Errorf("%s is kept", ref.Name)
			}
		}
	})
	t.Run("the recipient's own node key", func(t *testing.T) {
		_, b, co, done := scene(t, func(_, b *peer, k *peerlink.NewKeys) { k.Node = b.node })
		if _, err := accept(co, done); !errors.Is(err, party.ErrNodeKeyInUse) {
			t.Errorf("%v", err)
		}
		if p, err := b.app.Peer(ctx, "alice"); err != nil || p.Fingerprint != done.Old {
			t.Errorf("the registry changed: %v", err)
		}
	})
	t.Run("rejected", func(t *testing.T) {
		_, b, co, done := scene(t, nil)
		if err := co.RejectRotation(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
		if ok, _ := exists(b, peerport.AnnouncedAddress(done.Old)); ok {
			t.Error("the address is kept")
		}
		if ok, _ := exists(b, peerport.PeerAddress("alice")); !ok {
			t.Error("the address in use is gone")
		}
	})
	t.Run("revoked", func(t *testing.T) {
		_, b, _, done := scene(t, nil)
		if _, err := (parties.Revoke{Store: b.Store, Registry: b.Registry, Clock: c, Hooks: []func(ports.NamedWriter, party.Party) error{peerlink.OnRevoke}}).Run(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
		if ok, _ := exists(b, peerport.AnnouncedAddress(done.Old)); ok {
			t.Error("the address is kept")
		}
	})
}

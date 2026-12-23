package releasetags

import (
	"context"
	"errors"
	"testing"
	"time"

	"tailscale.com/tailcfg"

	engine "github.com/mochipool/workbench/spo/internal/adapters/peerlink"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/peertunnel"
	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// device is one side of the peer link over the real adapters: its own store,
// identity and keys, and real tunnel engines.
type device struct {
	*partyrig.Workspace
	tun  peertunnel.Tunnel
	app  peerlink.Service
	link *engine.Link
}

func (d *device) put(t *testing.T, ref ports.NamedRef, b *secret.Buffer) {
	t.Helper()
	if err := d.Store.Update(context.Background(), func(w ports.NamedWriter) error { return w.PutSecret(ref, b) }); err != nil {
		t.Fatal(err)
	}
}

func newDevice(t *testing.T, ctx context.Context, name string, clock *partyrig.Clock, reg *tailcfg.DERPRegion) *device {
	t.Helper()
	nodeKey, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	defer nodeKey.Destroy()
	psk, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	defer psk.Destroy()
	pub, err := tailcat.PublicKey(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	w := partyrig.NewWithNode(t, name, clock, partyrig.NewChain(clock.Now()), &pub)
	d := &device{Workspace: w, tun: peertunnel.New(peertunnel.Config{Vault: w.Store, Region: reg, Logf: quiet})}
	d.app = peerlink.Service{Store: w.Store, Parties: w.Registry, Replay: w.Replay, Kit: w.Kit, Clock: clock, Guard: secret.TryTake, CheckAddress: peertunnel.CheckAddress}
	d.put(t, ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}, nodeKey)
	d.put(t, ports.NamedRef{Name: "local", Kind: ports.TailcatPSK}, psk)
	addr, err := d.tun.NewAddress(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer addr.Destroy()
	d.put(t, peerport.OwnAddress, addr)
	return d
}

func (d *device) enrol(o *device) {
	d.Enroll(o.Workspace, o.Name, []party.Role{party.RoleSigner}, nil)
}

// card is d's link card for the party it enrolled as name.
func (d *device) card(t *testing.T, ctx context.Context, name string) []byte {
	t.Helper()
	to, err := d.app.Peer(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	dial, err := d.tun.DialKey(*to.Identity.Node)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := d.Store.Open(ctx, peerport.OwnAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer addr.Destroy()
	f, err := d.app.ExportCard(ctx, &to, peerlink.CardContent{Address: addr}, dial)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (d *device) start(t *testing.T, ctx context.Context) {
	t.Helper()
	l, err := engine.Start(ctx, engine.Config{Directory: d.app, Tunnel: d.tun, OnFault: func(err error) { t.Logf("%s: %v", d.Name, err) }})
	if err != nil {
		t.Fatal(err)
	}
	d.link = l
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	})
}

// The peer link as shipped: two enrolled devices connect and one envelope is
// acknowledged by the other's device; a third, which holds the address but was
// never enrolled, does not connect.
//
// spec: SPO-Xpeerlink-SEC-203, SPO-Xpeerlink-INV-205
func TestPeerLinkUnderReleaseTags(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a dial that must run into its time limit")
	}
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	reg := region(t)
	clock := partyrig.NewClock(time.Unix(1_800_000_000, 0).UTC())
	alice, bob, mallory := newDevice(t, ctx, "alice", clock, reg), newDevice(t, ctx, "bob", clock, reg), newDevice(t, ctx, "mallory", clock, reg)
	alice.enrol(bob)
	bob.enrol(alice)
	if _, err := bob.app.ImportCard(ctx, alice.card(t, ctx, "bob")); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.app.ImportCard(ctx, bob.card(t, ctx, "alice")); err != nil {
		t.Fatal(err)
	}
	mallory.enrol(alice)
	stolen, err := alice.Store.Open(ctx, peerport.OwnAddress)
	if err != nil {
		t.Fatal(err)
	}
	mallory.put(t, peerport.PeerAddress("alice"), stolen)
	stolen.Destroy()

	alice.start(t, ctx)
	bob.start(t, ctx)
	sent := []byte("an envelope, as far as the link knows")
	got := make(chan []byte, 1)
	go func() {
		for { // an envelope sent again can arrive again, and each wants its answer
			d, err := bob.link.Receive(ctx)
			if err != nil || d.From != alice.Identity.Fingerprint {
				return
			}
			select {
			case got <- d.Received.Envelope:
			default:
			}
			d.Ack()
		}
	}()
	if err := alice.link.Connect(ctx, bob.Identity.Fingerprint); err != nil {
		t.Fatal(err)
	}
	// nil means bob's device answered with the envelope's hash. Both dial, and until
	// two crossing connections settle on one, what was on the losing one is sent
	// again, as a caller does.
	for {
		err := alice.link.Send(ctx, bob.Identity.Fingerprint, sent)
		if err == nil {
			break
		}
		if !errors.Is(err, peerport.ErrNotAcknowledged) && !errors.Is(err, envelopeport.ErrNoRoute) {
			t.Fatal(err)
		}
		if err := alice.link.Connect(ctx, bob.Identity.Fingerprint); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case e := <-got:
		if string(e) != string(sent) {
			t.Fatalf("bob received %q", e)
		}
	case <-ctx.Done():
		t.Fatal("bob received nothing")
	}

	mallory.start(t, ctx)
	short, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	if err := mallory.link.Connect(short, alice.Identity.Fingerprint); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a device that alice did not enrol: %v", err)
	}
}

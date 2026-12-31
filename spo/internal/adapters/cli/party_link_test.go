package cli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/envelope"
	"github.com/mochipool/workbench/spo/internal/adapters/partystore"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/test/fakelink"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

// A command that wants the link gets one with the workspace's roster; the address
// is chosen and stored once; offline mode has none.
//
// spec: SPO-Xpeerlink-IF-203, SPO-Xparty-MODE-001
func TestStartLinkChoosesTheAddressOnce(t *testing.T) {
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	k, err := tailcat.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	if err := st.Update(ctx, func(w ports.NamedWriter) error {
		return w.PutSecret(ports.NamedRef{Name: "local", Kind: ports.TailcatNodeKey}, k)
	}); err != nil {
		t.Fatal(err)
	}
	chosen, started := 0, 0
	kit := &PartyKit{Kit: envelope.Kit{Store: st, Vault: st}, Registry: partystore.Registry{}, Replay: partystore.Replay{},
		Tailcat: TailcatOps{NewNodeKey: tailcat.NewKey, NodePublic: tailcat.PublicKey},
		Link: LinkOps{Registry: partystore.Registry{}, OutboxPoll: 50 * time.Millisecond,
			NewAddress: func(context.Context, string, *secret.Buffer, *secret.Buffer) (*secret.Buffer, error) {
				chosen++
				return secret.TryTake([]byte("an address"))
			},
			Start: func(_ context.Context, c LinkConfig) (peerport.Link, error) {
				started++
				if c.Directory == nil {
					t.Error("no directory")
				}
				return fakelink.NewHub().Link(party.Fingerprint{1}, nil), nil
			}}}
	r := &partyRun{s: &session{Store: st}, env: &Env{Mode: ModeOnline, Clock: partyrig.NewClock(partyT0), Party: kit}}
	for range 2 {
		l, err := r.startLink(ctx, false, func(error) {})
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	if chosen != 1 || started != 2 {
		t.Errorf("%d addresses chosen for %d starts", chosen, started)
	}
	for _, ref := range []ports.NamedRef{peerport.OwnAddress, {Name: "local", Kind: ports.TailcatPSK}} {
		b, err := st.Open(ctx, ref)
		if err != nil {
			t.Fatalf("%v: %v", ref, err)
		}
		b.Destroy()
	}
	// another address has another shared key; one that cannot be chosen changes nothing
	stored := func(ref ports.NamedRef) string {
		b, err := st.Open(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Destroy()
		return use(t, b)
	}
	psk := ports.NamedRef{Name: "local", Kind: ports.TailcatPSK}
	before := stored(psk)
	works := kit.Link.NewAddress
	kit.Link.NewAddress = func(context.Context, string, *secret.Buffer, *secret.Buffer) (*secret.Buffer, error) {
		return nil, errors.New("no region")
	}
	if _, _, err := r.ownLinkAddress(ctx, true); err == nil || stored(psk) != before {
		t.Errorf("a failed renewal changed the key: %v", err)
	}
	given := ""
	kit.Link.NewAddress = func(c context.Context, d string, n, k *secret.Buffer) (*secret.Buffer, error) {
		given = use(t, k)
		return works(c, d, n, k)
	}
	a, isNew, err := r.ownLinkAddress(ctx, true)
	if err != nil || !isNew {
		t.Fatal(isNew, err)
	}
	a.Destroy()
	if after := stored(psk); after == before || after != given {
		t.Error("the shared key was not replaced by the one of the address")
	}
	r.env.Mode = ModeOffline
	if _, err := r.startLink(ctx, false, nil); err == nil || started != 2 {
		t.Error("the link was started in offline mode")
	}
}

func use(t *testing.T, b *secret.Buffer) (s string) {
	t.Helper()
	if err := b.Use(func(b []byte) error { s = string(b); return nil }); err != nil {
		t.Fatal(err)
	}
	return s
}

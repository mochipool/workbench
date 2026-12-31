package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/tstest/integration"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/peertunnel"
	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Two sealed workspaces that enrolled each other exchange link cards with the
// commands an operator types, and then the link that the program wires connects
// them and carries an envelope each way. While it runs, no other tunnel of the
// workspace starts.
//
// spec: SPO-Xpeerlink-IF-202, SPO-Xpeerlink-OUT-201, SPO-Xpeerlink-INV-203
func TestLinkCardsAndTheWiredLinkEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
	if derpRegion == nil {
		t.Fatal("no DERP region")
	}
	t.Cleanup(func() { derpRegion = nil })
	alice, bob := copyWorkspace(t), copyWorkspace(t)
	groups := map[string]string{}
	for d, label := range map[string]string{alice: "alice", bob: "bob"} {
		os.WriteFile(filepath.Join(d, "config.toml"), []byte("network = \"preview\"\nmode = \"online\"\n"), 0o600)
		groups[d] = first4(t, mustParty(t, d, nil, nil, "party", "init", "--label", label, "--tailcat"))
	}
	tmp := t.TempDir()
	aID, aCard, bCard := filepath.Join(tmp, "a.id"), filepath.Join(tmp, "a.card"), filepath.Join(tmp, "b.card")
	// the older exchange with sealed cards: three files
	mustParty(t, alice, nil, nil, "party", "export", aID)
	mustParty(t, bob, []string{groups[alice]}, nil, "party", "enroll", aID, "--as", "alice", "--role", "signer")
	mustHave(t, mustParty(t, bob, nil, nil, "party", "card", "list"), "alice", "no card")
	out := mustParty(t, bob, nil, nil, "party", "card", "export", bCard, "--for", "alice")
	mustHave(t, out, "sealed: only alice can open it", "no card from alice")
	if strings.Contains(out, "new address") { // nobody holds an older card yet
		t.Errorf("a first card warns about older ones:\n%s", out)
	}
	if again := mustParty(t, bob, nil, nil, "party", "card", "export", bCard, "--for", "alice", "--overwrite"); strings.Contains(again, "new address") {
		t.Errorf("the address changed:\n%s", again)
	}
	if out, err := party3(t, alice, nil, nil, "party", "card", "import", bCard); err == nil || !strings.Contains(err.Error(), "enroll its maker first") {
		t.Errorf("a card of a party that is not enrolled: %v\n%s", err, out)
	}
	out = mustParty(t, alice, []string{groups[bob]}, nil, "party", "enroll", bCard, "--as", "bob", "--role", "signer")
	mustHave(t, out, "Enrolled bob", "Imported the link card of bob")
	mustParty(t, alice, nil, nil, "party", "card", "export", aCard, "--for", "bob")
	mustHave(t, mustParty(t, bob, nil, nil, "party", "card", "import", aCard), "Imported the link card of alice")
	if out, err := party3(t, bob, nil, nil, "party", "card", "import", aCard); err == nil || !strings.Contains(err.Error(), "imported before") {
		t.Errorf("a second import: %v\n%s", err, out)
	}
	if out, err := party3(t, alice, nil, nil, "party", "card", "export", aCard+"2", "--for", "nobody"); err == nil {
		t.Errorf("a card for a party that is not enrolled:\n%s", out)
	}
	mustHave(t, mustParty(t, bob, nil, nil, "party", "card", "list"), "alice", "card imported")
	relayPasses(t, alice, bob)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	up := func(dir string) peerport.Link {
		st := storeOf(t, dir)
		env, err := wire(st.S, cli.WireOptions{Workspace: dir, Mode: cli.ModeOnline, Config: cli.WorkspaceConfig{Network: "preview", Mode: cli.ModeOnline}})
		if err != nil {
			t.Fatal(err)
		}
		k := env.Party
		dirc := peerlink.Service{Store: st, Parties: k.Link.Registry, Replay: k.Replay, Kit: k.Kit, Clock: env.Clock, Guard: secret.TryTake, CheckAddress: func(a []byte, n party.NodeKey) error { return k.Link.CheckAddress("", a, n) }}
		l, err := k.Link.Start(ctx, cli.LinkConfig{Directory: dirc, OnFault: func(err error) { t.Log(err) }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Link.Start(ctx, cli.LinkConfig{Directory: dirc}); !errors.Is(err, peertunnel.ErrInUse) {
			t.Errorf("a second link of one workspace: %v", err)
		}
		return l
	}
	a, b := up(alice), up(bob)
	if out, err := party3(t, alice, nil, nil, "party", "serve", "--shelley-genesis", writeGenesis(t)); err == nil || !strings.Contains(err.Error(), "using its tunnel") {
		t.Errorf("party serve beside the link: %v\n%s", err, out)
	}
	for _, l := range [][2]peerport.Link{{a, b}, {b, a}} {
		go func() {
			for {
				d, err := l[1].Receive(ctx)
				if err != nil {
					return
				}
				d.Ack()
			}
		}()
		to := l[0].Presence().Peers[0].Party
		for {
			if err := l[0].Connect(ctx, to); err != nil {
				t.Fatal(err)
			}
			if err := l[0].Send(ctx, to, []byte("sealed")); err == nil {
				break
			}
		}
	}
	for _, l := range []peerport.Link{a, b} {
		if err := l.Close(); err != nil {
			t.Error(err)
		}
	}
}

// relayPasses: the pass of a device names the key it listens under and the one its
// peer dials it under, as the peer itself works that out, and no peer.
//
// spec: SPO-Xrelay-IF-002, SPO-Xrelay-IF-003
func relayPasses(t *testing.T, alice, bob string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "alice.pass")
	mustHave(t, mustParty(t, alice, nil, nil, "relay", "pass", file), "Parties that can then call this device there: 1.", "  bob")
	if out, err := party3(t, alice, nil, nil, "relay", "pass", file); err == nil || !strings.Contains(err.Error(), "--overwrite") {
		t.Errorf("a pass over a file: %v\n%s", err, out)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	p, err := relay.ParsePass(b)
	if err != nil {
		t.Fatal(err)
	}
	link := func(dir string) (cli.LinkOps, peerport.Roster) {
		st := storeOf(t, dir)
		env, err := wire(st.S, cli.WireOptions{Workspace: dir, Mode: cli.ModeOffline, Config: cli.WorkspaceConfig{Network: "preview"}})
		if err != nil {
			t.Fatal(err)
		}
		k := env.Party
		ro, err := peerlink.Service{Store: st, Parties: k.Link.Registry, Replay: k.Replay, Kit: k.Kit, Clock: env.Clock}.Roster(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return k.Link, ro
	}
	_, a := link(alice)
	bobs, _ := link(bob)
	calls, err := bobs.DialKey(a.Listen)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Keys) != 2 || !slices.Contains(p.Keys, a.Listen) || !slices.Contains(p.Keys, calls) || p.Label != "alice" || strings.Contains(string(b), "bob") {
		t.Errorf("the pass is %s", b)
	}
}

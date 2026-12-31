package main

import (
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/tstest/integration"
)

// Two operators on two sealed workspaces, over the real link and an in-process
// relay: they exchange cards, the coordinator queues a request and a message while
// the other is away, the other's machine receives them in service mode, its
// operator reads, approves and answers beside the running service, and the
// registration completes. No server and no file is between them.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-IF-022, SPO-Xmail-INV-003, SPO-Xmail-OUT-001, SPO-Xparty-PRE-007
func TestSessionAndServeTwoOwnerRegistrationEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole journey of two operators, from their first command to the last")
	}
	derpRegion = integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1").Regions[1]
	if derpRegion == nil {
		t.Fatal("no DERP region")
	}
	t.Cleanup(func() { derpRegion = nil })
	w := newPartyWorld(t, true)
	for _, d := range []string{w.r.dir, w.bob} {
		os.WriteFile(filepath.Join(d, "config.toml"), []byte("network = \"preview\"\nmode = \"online\"\n"), 0o600)
	}
	tmp := t.TempDir()
	cCard, bCard := filepath.Join(tmp, "c.card"), filepath.Join(tmp, "b.card")
	mustParty(t, w.r.dir, nil, nil, "party", "card", "export", cCard, "--for", "bob")
	mustParty(t, w.bob, nil, nil, "party", "card", "export", bCard, "--for", "coord")
	mustParty(t, w.r.dir, nil, nil, "party", "card", "import", bCard)
	mustParty(t, w.bob, nil, nil, "party", "card", "import", cCard)

	mustHave(t, w.r.must(t, []string{"y"}, "pool", "register", "p", payer, "--allow-pending", "--offline"), "waiting for 1 signature(s)")
	snapshot := filepath.Join(tmp, "bob-snapshot.json")
	poolSnapshot(t, snapshot, w.r.payAddr)

	// Bob is away: both wait, and say so.
	mustHave(t, w.coord(nil, "party", "request", "queue", "p", "--purpose", "register the Quartz pool"), "1 request(s) sealed into the outbox")
	mustHave(t, mustParty(t, w.r.dir, nil, nil, "message", "bob", "the registration is ready"), "waiting: bob has not been online yet")

	coord := startBg(t, w.r.dir, "session", "--shelley-genesis", w.r.genesis)
	coord.waitFor(t, "Outbox: 2 waiting")
	bob := startBg(t, w.bob, "serve", "--own-snapshot", snapshot, "--shelley-genesis", w.r.genesis)
	bob.waitFor(t, "is pending. Read it with: spo party review")
	bob.waitFor(t, "a message from coord. Read it with: spo inbox read")
	coord.waitFor(t, "bob is online")
	coord.waitFor(t, "the message ")
	notLeaked(t, coord.out.String()+bob.out.String(), "tailcat1", "psk")
	notLeaked(t, bob.out.String(), "the registration is ready")
	mustHave(t, mustParty(t, w.r.dir, nil, nil, "outbox"), "delivered to bob's device at ")

	// Beside the service, in another process of the same workspace.
	mustHave(t, mustParty(t, w.bob, nil, nil, "inbox"), "Waiting for your decision (1):", "the registration is ready")
	reqs := mustParty(t, w.bob, nil, nil, "party", "requests", "--own-snapshot", snapshot, "--shelley-genesis", w.r.genesis)
	id := reqIDRE.FindStringSubmatch(reqs)[1]
	review, err := party3(t, w.bob, nil, nil, "party", "review", id, "--own-snapshot", snapshot, "--shelley-genesis", w.r.genesis)
	if err != nil {
		t.Fatalf("%v\n%s", err, review)
	}
	out, err := party3(t, w.bob, []string{"y"}, []string{testPass}, "party", "approve", id, "--own-snapshot", snapshot, "--shelley-genesis", w.r.genesis)
	if err != nil {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	mustHave(t, out, "Signed.", "it goes in a session")
	mustParty(t, w.bob, nil, nil, "message", "coord", "signed")
	coord.waitFor(t, "The collection is complete")
	coord.waitFor(t, "    | signed")

	if out, err := party3(t, w.bob, nil, nil, "session", "--shelley-genesis", w.r.genesis); err == nil {
		t.Errorf("a session beside the service:\n%s", out)
	}
	bob.stop(t)
	coord.waitFor(t, "bob is offline")
	coord.stop(t)
	mustHave(t, bob.out.String(), "Stopped serving.")
	w.finish(bodyHashRE.FindStringSubmatch(review)[1], "--offline")
}

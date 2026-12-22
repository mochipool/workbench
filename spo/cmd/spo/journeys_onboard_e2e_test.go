package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// The journeys of ADR 0016 as an operator who takes the obvious way meets them
// (docs/development/journey-findings.md). The ten journeys themselves are in
// journeys_e2e_test.go.

// J1-1: a person at a terminal who names no mode is asked which one, and a script
// gets offline, as before.
//
// spec: SPO-Xcustody-IF-012
func TestJourney01InitAsksForTheMode(t *testing.T) {
	ask := func(lines ...string) (string, string, error) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "w")
		term := &fakeTerm{secrets: []string{testPass, testPass, "@LASTGROUP"}, lines: lines}
		out, err := exec(t, term, "-C", dir, "init", "--network", "preview")
		return dir, out, err
	}
	// an empty answer is no answer: there is no default
	_, out, err := ask("", "lite", "light", "y")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "Which mode?", "air-gapped", "no sessions", "mode light", "third-party service")
	if _, out, err = ask("1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "mode offline", "With one computer and no backup, NOTHING can be recovered")
	if dir, out, err := ask("", "", ""); err == nil || exists(filepath.Join(dir, "workspace.spo")) {
		t.Errorf("no mode chosen, and yet: %v\n%s", err, out)
	}
	// no terminal for a line, and a script: not asked
	if _, out, err = ask(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "mode offline")
	o := filepath.Join(t.TempDir(), "s")
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	_, rfd := fdOut(t)
	out, err = exec(t, &fakeTerm{lines: []string{"light"}}, "-C", o, "init", "--network", "preview", "--passphrase-fd", pfd, "--recovery-key-fd", rfd)
	if err != nil || strings.Contains(out, "Which mode?") || !strings.Contains(out, "mode offline") {
		t.Errorf("a script was asked: %v\n%s", err, out)
	}
}

// J2-1: a workspace that was offline first has an identity that cannot connect.
// Every message about it names the command that adds the node key, and after it
// and the peer's confirmation the two meet.
//
// spec: SPO-Xparty-INV-107, SPO-Xparty-IF-008
func TestJourney02OfflineIdentityGetsANodeKey(t *testing.T) {
	standIns(t)
	derp := privateDERP(t)
	bob := newPeers(t, derp, "bob")[0]
	bob.identity()
	carol := newOperator(t, "carol", "offline")
	mustHave(t, carol.do("party", "init", "--label", "carol"), "FILE ONLY", "spo party rotate --tailcat")
	mustHave(t, carol.do("party", "show"), "spo party rotate --tailcat")
	old := first4(t, carol.do("party", "show"))
	carol.do("provider", "set", "koios", "--url", "http://"+koiosLoopback+"/api/v1", "--yes")
	carol.do("mode", "set", "light")
	carol.setting("\n[tailcat]\nderp_map_url = \"" + derp + "\"\n")
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	carol.do("party", "export", at("carol.id"))
	bob.answer([]string{old}, "party", "enroll", at("carol.id"), "--as", "carol", "--role", "signer")
	bob.do("party", "export", at("bob.id"))
	carol.answer([]string{bob.groups}, "party", "enroll", at("bob.id"), "--as", "bob", "--role", "signer")
	carol.refused("spo party rotate --tailcat", "party", "card", "export", at("no.card"), "--for", "bob")
	carol.refused("leave --link out", "party", "rotate", "--tailcat", "--link")

	out := carol.answer([]string{"y"}, "party", "rotate", "--tailcat")
	mustHave(t, out, "ADDS a tailcat node key", "(added)", "spo outbox export DIR")
	m := newFPRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no new fingerprint:\n%s", out)
	}
	carol.refused("nothing to add", "party", "rotate", "--tailcat")
	carol.do("outbox", "export", at("out"))
	files, err := filepath.Glob(at("out/*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%d announcements: %v", len(files), err)
	}
	bob.do(bob.g("inbox", "import", files[0])...)
	mustHave(t, bob.answer([]string{m[1][:19], "n"}, "party", "rotation", "accept", "carol"), "adds a tailcat node key", "Accepted.")
	carol.do("party", "card", "export", at("carol.card"), "--for", "bob")
	bob.do("party", "card", "import", at("carol.card"))
	bob.do("party", "card", "export", at("bob.card"), "--for", "carol")
	carol.do("party", "card", "import", at("bob.card"))
	a := bob.start("session")
	c := carol.start("session")
	c.waitFor(t, "bob is online")
	a.waitFor(t, "carol is online")
	c.stop(t)
	a.stop(t)
}

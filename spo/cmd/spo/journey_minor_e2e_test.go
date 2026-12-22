package main

import (
	"io"
	"strings"
	"sync"
	"testing"
)

// The small journey findings that the other journey tests do not pass by.

// An empty answer to the passphrase prompt is said in words, not as the state of
// a memory buffer (T-22).
//
// spec: SPO-Xcustody-OUT-884
func TestJourney01EmptyPassphraseIsSaid(t *testing.T) {
	o := newOperator(t, "alice", "offline")
	out, err := exec(t, &fakeTerm{secrets: []string{""}}, "-C", o.dir, "list")
	if err == nil {
		t.Fatalf("an empty passphrase opened the workspace:\n%s", out)
	}
	mustHave(t, err.Error(), "the passphrase is empty", "run the command again")
	if strings.Contains(err.Error(), "buffer") {
		t.Errorf("jargon: %v", err)
	}
}

// A host of this computer is announced in plain words, not as an escaped name.
//
// spec: SPO-Xhosts-OUT-885
func TestAnnouncedHostOfThisComputerIsPlainWords(t *testing.T) {
	var b strings.Builder
	r := relayMap{w: &b, once: new(sync.Once)}
	if err := r.open("http://127.0.0.1:8080/derp.json"); err != nil {
		t.Fatal(err)
	}
	mustHave(t, b.String(), "takes its relay map from this machine, which [tailcat] derp_map_url names")
	b.Reset()
	a := &announcing{inner: webHost("x"), w: io.Writer(&b), what: "pool metadata"}
	if _, err := a.Fetch(t.Context(), "http://localhost/p.json"); err != nil {
		t.Fatal(err)
	}
	mustHave(t, b.String(), "Fetching pool metadata from this machine, a host named on chain")
	if got := hostName("relay.example.org"); got != `"relay.example.org"` {
		t.Errorf("a host name is quoted: %s", got)
	}
}

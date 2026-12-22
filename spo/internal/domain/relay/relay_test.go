package relay

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

var cert = [32]byte{0xab, 1}

// spec: SPO-Xrelay-IF-001
func TestAddress(t *testing.T) {
	for _, a := range []Address{{"relay.example.org", 443, 3478, cert}, {"192.0.2.7", 8443, 1, cert}} {
		got, err := Parse(a.String())
		if err != nil || got != a {
			t.Errorf("%s: %+v, %v", a, got, err)
		}
	}
	good := Address{"relay.example.org", 443, 3478, cert}.String()
	for _, s := range []string{"", "https://relay.example.org", good + " ", good + "&x=1", good + "#x", strings.Replace(good, "cert=ab", "cert=AB", 1),
		strings.Replace(good, "3478", "03478", 1), strings.Replace(good, ":443", "", 1), strings.Replace(good, "443", "70000", 1), good[:len(good)-2],
		strings.Replace(good, "relay.", "Relay.", 1), strings.Replace(good, "relay.example.org", "0.0.0.0", 1), strings.Replace(good, "relay.example.org", "user@relay.example.org", 1),
		strings.Replace(good, "ab01", "0000", 1), strings.Replace(good, "relay.example.org", "[2001:db8::7]", 1), strings.Replace(good, "org:443", "org:443/", 1)} {
		if a, err := Parse(s); err == nil {
			t.Errorf("%q is taken as %+v", s, a)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(Address{"relay.example.org", 443, 3478, cert}.String())
	f.Fuzz(func(t *testing.T, s string) {
		if a, err := Parse(s); err == nil && a.String() != s {
			t.Errorf("%q is read as %q", s, a)
		}
	})
}

// spec: SPO-Xrelay-IF-002
func TestPass(t *testing.T) {
	a, b := party.NodeKey{2}, party.NodeKey{1}
	p, err := NewPass("alice", []party.NodeKey{a, b, a})
	if err != nil || len(p.Keys) != 2 || p.Keys[0] != b {
		t.Fatalf("%v %v", p, err) // sorted: the order tells nothing
	}
	got, err := ParsePass(p.Encode())
	if err != nil || got.Label != "alice" || len(got.Keys) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	for _, s := range []string{"", "{}", `{"spo-relay-pass":2}`, `{"spo-relay-pass":1,"keys":[]}`, `{"spo-relay-pass":1,"keys":["00"]}`,
		`{"spo-relay-pass":1,"keys":["` + strings.Repeat("0", 64) + `"]}`, strings.Repeat(" ", MaxPassBytes+1),
		`{"spo-relay-pass":1,"keys":["` + strings.Repeat(`","`, MaxPassKeys+1) + `"]}`} {
		if _, err := ParsePass([]byte(s)); err == nil {
			t.Errorf("%.60q is taken", s)
		}
	}
	many := make([]party.NodeKey, MaxPassKeys+1)
	for i := range many {
		many[i] = party.NodeKey{byte(i), byte(i >> 8), 1}
	}
	if _, err := NewPass("x", many); err == nil {
		t.Error("too many keys")
	}
	p, _ = NewPass(strings.Repeat("x", 200), many[1:])
	if n := len(p.Encode()); n > MaxPassBytes {
		t.Errorf("the largest pass has %d bytes and is not read back", n)
	}
}

// spec: SPO-Xrelay-SEC-001
func TestMembers(t *testing.T) {
	s := State{Address: Address{"relay.example.org", 443, 3478, cert}}
	a, b, shared := party.NodeKey{1}, party.NodeKey{2}, party.NodeKey{3}
	allow := func(n string, keys ...party.NodeKey) bool {
		t.Helper()
		r, err := s.Allow(n, Pass{Keys: keys})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if len(s.Allowed()) != 0 || allow("bob", b, shared) || allow("alice", a, shared) {
		t.Fatal("a new relay has members")
	}
	if !allow("alice", shared) || s.Allowed()[a] || !s.Allowed()[b] {
		t.Error("a new pass does not replace the old one")
	}
	if err := s.Deny("bob"); err != nil || s.Allowed()[b] || !s.Allowed()[shared] {
		t.Errorf("deny: %v %v", err, s.Members)
	}
	if err := s.Deny("bob"); err == nil {
		t.Error("denied twice")
	}
	for _, n := range []string{"", "a b", "\x1b", strings.Repeat("a", 65)} {
		if _, err := s.Allow(n, Pass{Keys: []party.NodeKey{a}}); err == nil {
			t.Errorf("the name %q is taken", n)
		}
	}
	if _, err := s.Allow("carol", Pass{}); err == nil || len(s.Members) != 1 {
		t.Error("a member without keys")
	}
	if bytes.Contains([]byte(s.Address.String()), []byte("\n")) {
		t.Error("the address has a line break")
	}
}

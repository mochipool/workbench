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

// The parts of a URL that an address does not have, and every second way to write
// one that it has.
//
// spec: SPO-Xrelay-IF-001
func TestOnlyTheOneFormOfAnAddress(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	at := func(where, query string) string { return "spo-relay://" + where + query }
	q := "?stun=3478&cert=" + hash
	if _, err := Parse(at("relay.example.org:443", q)); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"another scheme":            "https://relay.example.org:443" + q,
		"the scheme in capitals":    "SPO-RELAY://relay.example.org:443" + q,
		"no slashes":                "spo-relay:relay.example.org:443" + q,
		"no scheme":                 "relay.example.org:443" + q,
		"a user":                    at("user@relay.example.org:443", q),
		"a user and a password":     at("user:pw@relay.example.org:443", q),
		"an empty user":             at("@relay.example.org:443", q),
		"no host":                   at(":443", q),
		"nothing":                   at("", q),
		"an IPv6 address":           at("[2001:db8::7]:443", q),
		"a bare IPv6 address":       at("2001:db8::7:443", q),
		"a name in brackets":        at("[relay.example.org]:443", q),
		"a zone":                    at("[fe80::1%25eth0]:443", q),
		"a mapped IPv4 address":     at("[::ffff:192.0.2.7]:443", q),
		"an IPv4 address with zero": at("192.0.2.07:443", q),
		"a short IPv4 address":      at("192.0.2:443", q),
		"a decimal IPv4 address":    at("3221225991:443", q),
		"an unspecified address":    at("0.0.0.0:443", q),
		"a multicast address":       at("224.0.0.1:443", q),
		"a trailing dot":            at("relay.example.org.:443", q),
		"an empty label":            at("relay..org:443", q),
		"an underscore":             at("my_relay.org:443", q),
		"a space":                   at("relay example.org:443", q),
		"a letter that is no ASCII": at("rel\u00e4y.example.org:443", q),
		"a control character":       at("relay.example.org\x00:443", q),
		"percent encoding in host":  at("relay%2eexample.org:443", q),
		"percent encoding in port":  at("relay.example.org:44%33", q),
		"no port":                   at("relay.example.org", q),
		"an empty port":             at("relay.example.org:", q),
		"port 0":                    at("relay.example.org:0", q),
		"port 65536":                at("relay.example.org:65536", q),
		"a negative port":           at("relay.example.org:-443", q),
		"a port with a sign":        at("relay.example.org:+443", q),
		"a port with a zero":        at("relay.example.org:0443", q),
		"a port with an underscore": at("relay.example.org:4_43", q),
		"a named port":              at("relay.example.org:https", q),
		"a port beyond an integer":  at("relay.example.org:99999999999999999999", q),
		"two ports":                 at("relay.example.org:443:443", q),
		"a path":                    at("relay.example.org:443/", q),
		"a longer path":             at("relay.example.org:443/derp", q),
		"no query":                  at("relay.example.org:443", ""),
		"an empty query":            at("relay.example.org:443", "?"),
		"no certificate":            at("relay.example.org:443", "?stun=3478"),
		"no STUN port":              at("relay.example.org:443", "?cert="+hash),
		"the other order":           at("relay.example.org:443", "?cert="+hash+"&stun=3478"),
		"two STUN ports":            at("relay.example.org:443", "?stun=3478&stun=3478&cert="+hash),
		"two certificates":          at("relay.example.org:443", q+"&cert="+hash),
		"two other certificates":    at("relay.example.org:443", q+"&cert="+strings.Repeat("cd", 32)),
		"one more key":              at("relay.example.org:443", q+"&x=1"),
		"a semicolon":               at("relay.example.org:443", "?stun=3478;cert="+hash),
		"the STUN key in capitals":  at("relay.example.org:443", "?STUN=3478&cert="+hash),
		"no STUN key":               at("relay.example.org:443", "?3478&cert="+hash),
		"STUN port 0":               at("relay.example.org:443", "?stun=0&cert="+hash),
		"STUN port 65536":           at("relay.example.org:443", "?stun=65536&cert="+hash),
		"percent encoding in STUN":  at("relay.example.org:443", "?stun=347%38&cert="+hash),
		"percent encoding in cert":  at("relay.example.org:443", "?stun=3478&cert=%61"+hash[1:]),
		"a plus in the cert":        at("relay.example.org:443", "?stun=3478&cert=+"+hash[1:]),
		"a cert in capitals":        at("relay.example.org:443", "?stun=3478&cert="+strings.ToUpper(hash)),
		"a short cert":              at("relay.example.org:443", q[:len(q)-2]),
		"a long cert":               at("relay.example.org:443", q+"ab"),
		"half a byte":               at("relay.example.org:443", q[:len(q)-1]),
		"a zero cert":               at("relay.example.org:443", "?stun=3478&cert="+strings.Repeat("00", 32)),
		"a fragment":                at("relay.example.org:443", q+"#x"),
		"an empty fragment":         at("relay.example.org:443", q+"#"),
		"a space before":            " " + at("relay.example.org:443", q),
		"a line break after":        at("relay.example.org:443", q+"\n"),
	} {
		if a, err := Parse(s); err == nil {
			t.Errorf("%s: %q is taken as %+v", name, s, a)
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

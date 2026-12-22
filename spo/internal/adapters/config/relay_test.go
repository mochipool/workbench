package config

import (
	"strings"
	"testing"
)

// A group has a relay of its own or a map, and never a relay it cannot check.
//
// spec: SPO-Xrelay-IF-001
func TestTheOwnRelay(t *testing.T) {
	const head = "network = \"preview\"\nmode = \"offline\"\n[tailcat]\n"
	addr := "spo-relay://relay.example.org:443?stun=3478&cert=" + strings.Repeat("ab", 32)
	c, err := Parse([]byte(head + "relay = \"" + addr + "\"\n"))
	if err != nil || c.Tailcat.Relay != addr {
		t.Fatalf("%+v %v", c.Tailcat, err)
	}
	b, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = Parse(b); err != nil || c.Tailcat.Relay != addr {
		t.Errorf("written and read: %+v %v\n%s", c.Tailcat, err, b)
	}
	for _, s := range []string{
		"relay = \"\"", "relay = \"https://relay.example.org\"", "relay = \"" + addr[:len(addr)-1] + "\"",
		"relay = \"" + addr + "\"\nderp_map_url = \"https://relay.example.org/map\"",
	} {
		if _, err := Parse([]byte(head + s + "\n")); err == nil || !strings.Contains(err.Error(), "relay") {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// Whoever answers for the map chooses the relay, so it does not come over a plain
// connection from another computer.
//
// spec: SPO-Xpeerlink-SEC-206
func TestTheMapComesOverHTTPS(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://relay.example.org/map": true, "http://127.0.0.1:1/map": true, "http://localhost/map": true, "http://[::1]:1/map": true, "": true,
		// names and numbers that a resolver on the way may answer for
		"http://map.localhost/map": false, "http://localhost./map": false, "http://127.1/map": false, "http://0.0.0.0/map": false, "http://[::]/map": false,
		"http://relay.example.org/map": false, "http://10.0.0.1/map": false, "ftp://127.0.0.1/map": false, "relay.example.org": false, "https:///map": false, "file:///etc/map": false,
	} {
		_, err := Parse([]byte("network = \"preview\"\nmode = \"offline\"\n[tailcat]\nderp_map_url = \"" + u + "\"\n"))
		if (err == nil) != ok {
			t.Errorf("%q: %v", u, err)
		}
	}
}

package netguard

import (
	"context"
	"net"
	"net/http"
	"os"
	"slices"
	"testing"
)

// The guard names and refuses a lookup, a proxied request and an address, and
// leaves loopback and reserved names alone. The attempts made here are on
// purpose, so this package's TestMain installs the guard and does not judge.
func TestMain(m *testing.M) {
	if err := Install(); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestTheGuardRefusesAndNames(t *testing.T) {
	// search domains of this computer may be appended: compare the prefix
	if _, err := net.DefaultResolver.LookupHost(context.Background(), "preview.koios.rest"); err == nil {
		t.Error("a name was resolved")
	}
	if _, err := net.DefaultResolver.LookupHost(context.Background(), "koios.invalid"); err == nil {
		t.Error("a reserved name was resolved")
	}
	// an address goes to the guard's proxy, which refuses it
	if r, err := http.Get("http://192.0.2.1:9/"); err == nil {
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("an address was reached: %s", r.Status)
		}
	}
	// and without a proxy the dialer of the default transport refuses it
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.Proxy = nil
	if _, err := (&http.Client{Transport: direct}).Get("http://192.0.2.2:9/"); err == nil {
		t.Error("an address was dialed")
	}
	if c, err := net.Dial("tcp", "localhost:1"); err == nil {
		c.Close()
	}
	got := Attempts()
	if !slices.Contains(got, "preview.koios.rest") {
		t.Errorf("the name is not recorded: %v", got)
	}
	for _, a := range got {
		if a == "koios.invalid" || a == "localhost" {
			t.Errorf("recorded %q", a)
		}
	}
	if !slices.Contains(got, "192.0.2.1") || !slices.Contains(got, "192.0.2.2:9") {
		t.Errorf("the address is not recorded: %v", got)
	}
}

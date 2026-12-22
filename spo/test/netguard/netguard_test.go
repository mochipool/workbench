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

// The host of a configured endpoint is let through, and no other: its name goes
// to the name server the resolver chose.
func TestTheGuardLetsAConfiguredEndpointThrough(t *testing.T) {
	t.Setenv("SPO_TEST_VAULT_ADDR", "https://vault.guard-test.org:8200")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	asked := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 512)
		n, _ := c.Read(b)
		asked <- b[:n]
	}()
	query := func(labels ...string) []byte {
		q := make([]byte, 14)
		for _, l := range labels {
			q = append(append(q, byte(len(l))), l...)
		}
		q = append(q, 0, 0, 1, 0, 1)
		q[1] = byte(len(q) - 2)
		return q
	}
	c, err := net.DefaultResolver.Dial(t.Context(), "udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(query("other", "guard-test", "org")); err == nil {
		t.Error("another host was let through")
	}
	q := query("Vault", "guard-test", "org")
	if _, err := c.Write(q); err != nil {
		t.Fatalf("the configured host: %v", err)
	}
	if got := <-asked; string(got) != string(q) {
		t.Errorf("the name server got %x", got)
	}
	if got := Attempts(); !slices.Contains(got, "other.guard-test.org") || slices.Contains(got, "Vault.guard-test.org") {
		t.Errorf("recorded %v", got)
	}
}

// A bucket may be a name under the S3 endpoint.
func TestTheGuardLetsABucketThrough(t *testing.T) {
	t.Setenv("SPO_TEST_S3_ENDPOINT", "https://s3.guard-test.org:9000")
	for host, want := range map[string]bool{"s3.guard-test.org": true, "S3.guard-test.ORG.": true, "bucket.s3.guard-test.org": true,
		"guard-test.org": false, "xs3.guard-test.org": false, "s3.guard-test.org.other.org": false, "": false} {
		if configured(host) != want {
			t.Errorf("%s: %v", host, !want)
		}
	}
	t.Setenv("SPO_TEST_S3_ENDPOINT", "")
	t.Setenv("SPO_TEST_VAULT_ADDR", "https://vault.guard-test.org:8200")
	if configured("x.vault.guard-test.org") {
		t.Error("a name under another service's host")
	}
}

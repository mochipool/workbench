package httpfetch

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

// local is a Fetcher that may reach the servers of these tests, which listen on
// 127.0.0.1: it opts in to what only a host the operator configured gets (plain
// http to the loopback, and any address). A test of a URL the chain chose that
// uses it says so; one about the refusal of local addresses does not use it.
func local(limit int64) Fetcher { return Fetcher{Limit: limit, OperatorHost: true} }

// trusting is the TLS configuration that trusts the certificate of s.
func trusting(s *httptest.Server) *tls.Config {
	return s.Client().Transport.(*http.Transport).TLSClientConfig
}

func TestFetchesWithAFixedUserAgentAndNoCredentials(t *testing.T) {
	var ua, auth, cookie, method string
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		ua, auth, cookie, method = r.UserAgent(), r.Header.Get("Authorization"), r.Header.Get("Cookie"), r.Method
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		w.Write([]byte(`{"name":"x"}`))
	})
	f := local(512)
	for i := 0; i < 2; i++ { // the cookie of the first answer is not sent back
		b, err := f.Fetch(context.Background(), s.URL)
		if err != nil || string(b) != `{"name":"x"}` {
			t.Fatalf("%q %v", b, err)
		}
	}
	if ua != "spo" || auth != "" || cookie != "" || method != "GET" {
		t.Errorf("ua %q auth %q cookie %q method %q", ua, auth, cookie, method)
	}
}

func TestRefusesWhatIsNotHTTPSOrLoopback(t *testing.T) {
	f := local(512)
	for _, u := range []string{"http://example.com/m.json", "http://10.0.0.1/m.json", "ftp://example.com/m", "file:///etc/passwd", "https://user:pw@example.com/m"} {
		_, err := f.Fetch(context.Background(), u)
		if !errors.Is(err, ErrScheme) && !errors.Is(err, ErrCredentials) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if _, err := (Fetcher{}).Fetch(context.Background(), "https://example.com/"); err == nil {
		t.Error("no limit set was accepted")
	}
}

// A URL that the chain or a provider chose is fetched over https only: plain
// http to the loopback, where the operator's own services listen, is refused
// before anything is sent unless the Fetcher was built to allow it.
//
// spec: SPO-Xhosts-SEC-994
func TestPlainHTTPToTheLoopbackIsRefusedByDefault(t *testing.T) {
	var hits atomic.Int32
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte("admin page")) })
	port := s.URL[strings.LastIndex(s.URL, ":"):]
	for _, u := range []string{s.URL, "http://localhost" + port + "/", "http://[::1]" + port + "/"} {
		if _, err := (Fetcher{Limit: 512}).Fetch(context.Background(), u); !errors.Is(err, ErrScheme) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the loopback service", hits.Load())
	}
	if b, err := local(512).Fetch(context.Background(), s.URL); err != nil || string(b) != "admin page" {
		t.Fatalf("with the opt-in: %q %v", b, err)
	}
}

func TestSizeLimitIsAnErrorNotATruncation(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("a", 600))) })
	_, err := local(512).Fetch(context.Background(), s.URL)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("%v", err)
	}
	b, err := local(600).Fetch(context.Background(), s.URL)
	if err != nil || len(b) != 600 {
		t.Fatalf("%d %v", len(b), err)
	}
}

// An answer that is not 200 is reported by its status code alone: no byte of
// its body, nor the reason phrase the server chose, reaches the error.
//
// spec: SPO-Xhosts-SEC-995
func TestAnErrorCarriesNothingOfTheAnswer(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		w.Write([]byte("secret-token=abc " + strings.Repeat("y", 100)))
	})
	_, err := local(512).Fetch(context.Background(), s.URL)
	if err == nil || err.Error() != "the server answered 500 Internal Server Error" {
		t.Fatalf("%v", err)
	}
	s = serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	if _, err = local(512).Fetch(context.Background(), s.URL); err == nil || err.Error() != "the server answered 299" {
		t.Fatalf("an unknown status: %q", err)
	}
}

func TestRedirects(t *testing.T) {
	// A redirect from http to http is not followed: redirects stay on https.
	var hits atomic.Int32
	target := serve(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte("x")) })
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) })
	_, err := local(512).Fetch(context.Background(), s.URL)
	if !errors.Is(err, ErrRedirect) || hits.Load() != 0 {
		t.Fatalf("%v (hits %d)", err, hits.Load())
	}
}

func TestRedirectChainOfHTTPSIsLimitedToThree(t *testing.T) {
	var n atomic.Int32
	var s *httptest.Server
	s = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		http.Redirect(w, r, s.URL+"/next", http.StatusFound)
	}))
	t.Cleanup(s.Close)
	f := Fetcher{Limit: 512, TLS: trusting(s), OperatorHost: true} // the server is on the loopback
	_, err := f.Fetch(context.Background(), s.URL)
	if !errors.Is(err, ErrRedirect) {
		t.Fatalf("%v", err)
	}
	if n.Load() != MaxRedirects+1 {
		t.Errorf("%d requests, want %d", n.Load(), MaxRedirects+1)
	}
	// Three redirects then an answer are fine.
	var m atomic.Int32
	var s2 *httptest.Server
	s2 = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.Add(1) <= MaxRedirects {
			http.Redirect(w, r, s2.URL+"/next", http.StatusFound)
			return
		}
		w.Write([]byte("done"))
	}))
	t.Cleanup(s2.Close)
	b, err := Fetcher{Limit: 512, TLS: trusting(s2), OperatorHost: true}.Fetch(context.Background(), s2.URL)
	if err != nil || string(b) != "done" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestContextCancelsAFetch(t *testing.T) {
	release := make(chan struct{})
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { <-release })
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := local(512).Fetch(ctx, s.URL); err == nil {
		t.Fatal("a cancelled context fetched")
	}
}

// counter listens on 127.0.0.1 and counts the connections it accepts.
func counter(t *testing.T) (net.Listener, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	return ln, &n
}

// A URL the chain chose is fetched over https from a public address only: the
// dialer refuses, after the name is resolved, the loopback, the private, shared,
// link-local, unique-local, unspecified and multicast ranges, in IPv4 and IPv6
// form and as IPv4 written in IPv6 form. So https to a service of the operator's
// machine or network (an admin page, a cloud's metadata service) is never
// connected to, and the error names the host and the reason.
//
// spec: SPO-Xhosts-SEC-996
func TestAChainURLIsNotDialledToALocalAddress(t *testing.T) {
	ln, conns := counter(t)
	port := ln.Addr().(*net.TCPAddr).Port
	p := ":" + strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	f := Fetcher{Limit: 512} // as the composition wires it for URLs the chain chose
	cases := map[string]string{
		"https://127.0.0.1" + p + "/admin":          `"127.0.0.1" is a loopback address`,
		"https://localhost" + p + "/admin":          `"localhost" resolves to`,
		"https://[::ffff:127.0.0.1]" + p + "/":      `is a loopback address`,
		"https://0.0.0.0" + p + "/":                 `is an unspecified address`,
		"https://0.1.2.3/":                          `is an unspecified address`,
		"https://10.1.2.3/":                         `"10.1.2.3" is a private address`,
		"https://172.16.0.1/":                       `is a private address`,
		"https://192.168.1.1/":                      `is a private address`,
		"https://[::ffff:192.168.1.1]/":             `is a private address`,
		"https://169.254.169.254/latest/meta-data/": `"169.254.169.254" is a link-local address`,
		"https://100.64.0.1/":                       `is a shared address`,
		"https://100.127.255.254/":                  `is a shared address`,
		"https://224.0.0.1/":                        `is a multicast address`,
		"https://255.255.255.255/":                  `is a broadcast address`,
	}
	// The dialer judges an address once it has a socket for it; where this system
	// has no IPv6 there is none, and the IPv6 forms are judged by localKind below.
	if l6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		l6.Close()
		for u, says := range map[string]string{
			"https://[::1]" + p + "/": `"::1" is a loopback address`,
			"https://[::]/":           `is an unspecified address`,
			"https://[fe80::1]/":      `is a link-local address`,
			"https://[fd00::1]/":      `is a unique-local address`,
			"https://[fc00::1]/":      `is a unique-local address`,
			"https://[fec0::1]/":      `is a site-local address`,
			"https://[ff02::1]/":      `is a multicast address`,
		} {
			cases[u] = says
		}
	} else {
		t.Logf("no IPv6 here (%v): its forms are judged without a dial", err)
	}
	for a, kind := range map[string]string{"::1": "a loopback address", "::": "an unspecified address", "fe80::1": "a link-local address", "fe80::1%eth0": "a link-local address",
		"fd00::1": "a unique-local address", "fc00::1": "a unique-local address", "fec0::1": "a site-local address", "ff02::1": "a multicast address", "ff05::2": "a multicast address"} {
		if k := localKind(netip.MustParseAddr(a)); k != kind {
			t.Errorf("%s is said to be %q, not %q", a, k, kind)
		}
	}
	for u, says := range cases {
		_, err := f.Fetch(context.Background(), u)
		if !errors.Is(err, ErrLocalAddress) || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "fetched only from a public address") {
			t.Errorf("%s: %v", u, err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n := conns.Load(); n != 0 {
		t.Errorf("%d connections to the loopback service on port %d", n, port)
	}
	// The ranges end where they should: the neighbours are public.
	for _, a := range []string{"100.63.255.255", "100.128.0.0", "172.32.0.1", "169.255.0.1", "1.1.1.1", "2001:db8::1", "::ffff:8.8.8.8", "fbff::1"} {
		if k := localKind(netip.MustParseAddr(a)); k != "" {
			t.Errorf("%s is said to be %s", a, k)
		}
	}
}

// A URL that the chain chose and that redirects to a local address is refused at
// the redirect, and the GET never reaches the local service, whose answer is
// therefore never read.
//
// spec: SPO-Xhosts-SEC-996, SPO-Xhosts-SEC-995
func TestARedirectToALocalAddressIsNotFollowed(t *testing.T) {
	var hit atomic.Value
	inside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Store(r.URL.RequestURI())
		w.Write([]byte("secret of the inside"))
	}))
	t.Cleanup(inside.Close)
	insidePort := inside.URL[strings.LastIndex(inside.URL, ":"):]
	for _, to := range []string{inside.URL + "/internal?x=1", "https://localhost" + insidePort + "/internal"} {
		var asked atomic.Int32
		public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			http.Redirect(w, r, to, http.StatusFound)
		}))
		defer func() {
			if asked.Load() != 1 {
				t.Errorf("redirect to %s: the first server was asked %d times", to, asked.Load())
			}
		}()
		t.Cleanup(public.Close)
		// The first server listens on the loopback too: the transport of this
		// test judges every address as a URL the chain chose does, except that
		// one, which stands for a public server.
		first := netip.MustParseAddrPort(public.Listener.Addr().String())
		tr := newTransport(trusting(public), func(ap netip.AddrPort) string {
			if ap == first {
				return ""
			}
			return publicOnly(ap)
		})
		_, err := Fetcher{Limit: 512}.fetch(context.Background(), public.URL, tr)
		if !errors.Is(err, ErrLocalAddress) || strings.Contains(err.Error(), "secret") {
			t.Errorf("redirect to %s: %v", to, err)
		}
	}
	if v, _ := hit.Load().(string); v != "" {
		t.Fatalf("the GET reached %s on the loopback", v)
	}
	// The operator's own host (the gateway of config.toml) may be on the loopback,
	// over https as well as http.
	b, err := Fetcher{Limit: 512, TLS: trusting(inside), OperatorHost: true}.Fetch(context.Background(), inside.URL+"/ipfs/x")
	if err != nil || string(b) != "secret of the inside" {
		t.Fatalf("the operator's host: %q %v", b, err)
	}
}

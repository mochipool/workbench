package httpfetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

// local is a Fetcher that may reach the plain http servers of these tests.
func local(limit int64) Fetcher { return Fetcher{Limit: limit, LoopbackHTTP: true} }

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
	f := Fetcher{Limit: 512, Transport: s.Client().Transport}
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
	b, err := Fetcher{Limit: 512, Transport: s2.Client().Transport}.Fetch(context.Background(), s2.URL)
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

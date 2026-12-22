// Package tickerstand is a stand-in for a ticker-protection service on the
// loopback: a test sets what it answers and reads what it was asked. It has the
// two forms of answer that spo reads, and the hostile ones.
package tickerstand

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

// Stand is the service. The zero answer is "OK" with status 200.
type Stand struct {
	srv *httptest.Server

	mu       sync.Mutex
	status   int
	body     string
	redirect string
	delay    time.Duration
	asked    []string
	done     chan struct{}
}

// Start runs the stand-in; Close stops it.
func Start() *Stand {
	s := &Stand{status: http.StatusOK, body: "OK", done: make(chan struct{})}
	s.srv = httptest.NewServer(s)
	return s
}

// Close stops the server and frees a slow request.
func (s *Stand) Close() { close(s.done); s.srv.Close() }

// URL is what [tickers] url is set to.
func (s *Stand) URL() string { return s.srv.URL + "/check" }

// Answer sets the status and the body of the next answers.
func (s *Stand) Answer(status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body, s.redirect = status, body, ""
}

// Reserve answers that the pool holds the ticker.
func (s *Stand) Reserve(ticker, pool string) {
	s.Answer(http.StatusOK, `{"ticker":"`+ticker+`","pool":"`+pool+`"}`)
}

// Redirect answers with a redirect to the URL.
func (s *Stand) Redirect(to string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redirect = to
}

// Delay holds back every answer.
func (s *Stand) Delay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// Asked are the queries received, each as sent.
func (s *Stand) Asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

// ServeHTTP implements http.Handler.
func (s *Stand) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.asked = append(s.asked, r.URL.RawQuery)
	status, body, to, delay := s.status, s.body, s.redirect, s.delay
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-s.done:
		case <-r.Context().Done():
		}
	}
	if to != "" {
		http.Redirect(w, r, to, http.StatusFound)
		return
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

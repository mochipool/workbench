package wsock

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// server upgrades every request and hands the raw connection to f. The frames in
// these tests are written by hand from RFC 6455; the client has also spoken to a
// real Ogmios (docs/development/real-service-tests.md).
func server(t *testing.T, edit func(http.Header), f func(net.Conn, *bufio.ReadWriter)) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Version") != "13" {
			t.Error("no upgrade was asked for")
		}
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + handshakeGUID))
		h := w.Header()
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "websocket")
		h.Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(sum[:]))
		if edit != nil {
			edit(h)
		}
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if f != nil {
			f(conn, rw)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// received reads one masked client frame.
func received(t *testing.T, r io.Reader) (op byte, payload []byte) {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil
	}
	if h[1]&0x80 == 0 {
		t.Error("a client frame is not masked")
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var b [2]byte
		io.ReadFull(r, b[:])
		n = int(b[0])<<8 | int(b[1])
	}
	buf := make([]byte, 4+n)
	io.ReadFull(r, buf)
	for i := range n {
		buf[4+i] ^= buf[i&3]
	}
	return h[0] & 0x0f, buf[4:]
}

func dial(t *testing.T, s *httptest.Server, max int64) (*Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return Dial(ctx, s.Client(), s.URL, http.Header{"X-Key": {"k"}}, max)
}

func TestAConversation(t *testing.T) {
	long := strings.Repeat("x", 300)
	s := server(t, nil, func(c net.Conn, rw *bufio.ReadWriter) {
		if op, p := received(t, rw); op != opText || string(p) != long {
			t.Errorf("%d %q", op, p)
		}
		c.Write([]byte{0x01, 2, 'h', 'e'})    // begins
		c.Write([]byte{0x89, 1, 'p'})         // a ping in between
		c.Write([]byte{0x00, 2, 'l', 'l'})    // goes on
		c.Write([]byte{0x80, 1, 'o'})         // ends
		c.Write([]byte{0x81, 126, 0, 1, '!'}) // the longer length form
		if op, p := received(t, rw); op != opPong || string(p) != "p" {
			t.Errorf("the ping was answered with %d %q", op, p)
		}
		c.Write([]byte{0x88, 2, 0x03, 0xe8})
		received(t, rw)
	})
	c, err := dial(t, s, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Write([]byte(long)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"hello", "!"} {
		if m, err := c.Read(); err != nil || string(m) != want {
			t.Fatalf("%q %v", m, err)
		}
	}
	if _, err := c.Read(); !errors.Is(err, ErrClosed) {
		t.Errorf("%v", err)
	}
}

func TestDialRefusals(t *testing.T) {
	for name, edit := range map[string]func(http.Header){
		"accept":      func(h http.Header) { h.Set("Sec-WebSocket-Accept", "x") },
		"extension":   func(h http.Header) { h.Set("Sec-WebSocket-Extensions", "permessage-deflate") },
		"subprotocol": func(h http.Header) { h.Set("Sec-WebSocket-Protocol", "ogmios.v1") },
	} {
		if c, err := dial(t, server(t, edit, nil), 100); err == nil {
			c.Close()
			t.Errorf("%s was accepted", name)
		}
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no key", http.StatusUnauthorized) }))
	defer plain.Close()
	var se *StatusError
	if _, err := dial(t, plain, 100); !errors.As(err, &se) || se.Status != http.StatusUnauthorized || !strings.Contains(string(se.Body), "no key") {
		t.Errorf("%v", err)
	}
}

// The end of the context ends a read that waits.
func TestTheContextEndsTheConversation(t *testing.T) {
	s := server(t, nil, func(_ net.Conn, rw *bufio.ReadWriter) { received(t, rw) })
	ctx, cancel := context.WithCancel(context.Background())
	hc := s.Client()
	hc.Timeout = time.Minute // which would take the writer away
	c, err := Dial(ctx, hc, s.URL, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := c.Read(); err == nil {
		t.Error("a read outlived its context")
	}
}

type pipe struct {
	io.Reader
	io.Writer
}

func (pipe) Close() error { return nil }

func TestHostileFrames(t *testing.T) {
	for name, b := range map[string][]byte{
		"masked":               {0x81, 0x81, 0, 0, 0, 0, 'x'},
		"reserved bit":         {0xc1, 1, 'x'},
		"binary":               {0x82, 1, 'x'},
		"too large":            {0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0},
		"negative length":      {0x81, 127, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"too large in parts":   append(append([]byte{0x01, 60}, bytes.Repeat([]byte{'a'}, 60)...), append([]byte{0x80, 60}, bytes.Repeat([]byte{'a'}, 60)...)...),
		"fragmented ping":      {0x09, 0},
		"long ping":            {0x89, 126, 0, 200},
		"continuation first":   {0x80, 0},
		"message in a message": {0x01, 0, 0x81, 0},
		"cut off":              {0x81, 5, 'x'},
		"not UTF-8":            {0x81, 1, 0xff},
		"nothing":              nil,
	} {
		if m, err := newConn(pipe{bytes.NewReader(b), io.Discard}, 100).Read(); err == nil {
			t.Errorf("%s: %q was accepted", name, m)
		}
	}
}

// Whatever the server sends, a read returns, and no message is over the limit.
func FuzzRead(f *testing.F) {
	f.Add([]byte{0x81, 2, 'o', 'k', 0x89, 0, 0x01, 1, 'a', 0x80, 1, 'b', 0x88, 0})
	f.Add([]byte{0x81, 126, 0, 3, 'a', 'b', 'c'})
	f.Fuzz(func(t *testing.T, b []byte) {
		c := newConn(pipe{bytes.NewReader(b), io.Discard}, 64)
		for {
			m, err := c.Read()
			if err != nil {
				return
			}
			if len(m) > 64 {
				t.Fatalf("a message of %d bytes", len(m))
			}
		}
	})
}

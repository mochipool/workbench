package grpcwire

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"github.com/mochipool/workbench/spo/test/h2raw"
)

// read is a connection of these bytes.
type read struct {
	net.Conn
	io.Reader
	closed bool
}

func (r *read) Read(p []byte) (int, error) { return r.Reader.Read(p) }
func (r *read) Close() error               { r.closed = true; return nil }

// The frames are found wherever a read ends, and what arrives is what was sent.
//
// spec: SPO-Xpeerlink-SEC-865
func TestFramesAreCounted(t *testing.T) {
	call := func(id uint32) []byte { return h2raw.Call(id, "/x.Y/Z") }
	small := h2raw.Frame(h2raw.Data, 0, 1, []byte{1})
	big := h2raw.Frame(h2raw.Data, 0, 1, make([]byte, bigFrame))
	for name, c := range map[string]struct {
		sent []byte
		ok   bool
	}{
		"two calls":                 {slices.Concat(call(1), small, call(3), big, small), true},
		"three":                     {slices.Concat(call(1), call(3), call(5)), false},
		"a call in many parts":      {slices.Concat(call(1), h2raw.Frame(9, 0, 1, nil), h2raw.Frame(9, 0, 1, nil)), false},
		"a call's bytes in a frame": {h2raw.Frame(h2raw.Data, 0, 1, bytes.Repeat(call(1), 40)), true},
		"many big frames":           {bytes.Repeat(big, frameBurst+100), true},
		"many small ones":           {bytes.Repeat(small, 2*frameBurst), false},
		"many settings":             {bytes.Repeat(h2raw.Frame(h2raw.Settings, 0, 0, nil), 2*frameBurst), false},
		"many of an unknown type":   {bytes.Repeat(h2raw.Frame(99, 0, 0, nil), 2*frameBurst), false},
	} {
		sent := append(h2raw.Preface(), c.sent...)
		for way, r := range map[string]io.Reader{"whole": bytes.NewReader(sent), "halves": iotest.HalfReader(bytes.NewReader(sent)), "bytes": iotest.OneByteReader(bytes.NewReader(sent))} {
			if way == "bytes" && len(sent) > 1<<20 {
				continue
			}
			raw := &read{Reader: r}
			got, err := io.ReadAll(ServerFrames(raw, 2))
			switch {
			case c.ok && (err != nil || raw.closed || !bytes.Equal(got, sent)):
				t.Errorf("%s, %s: %d of %d bytes, %v", name, way, len(got), len(sent), err)
			case !c.ok && (!errors.Is(err, ErrFrames) || !raw.closed):
				t.Errorf("%s, %s: %v", name, way, err)
			}
		}
	}
	// A client reads no preface, and headers and trailers for each call.
	f := ClientFrames(&read{Reader: bytes.NewReader(bytes.Repeat(call(1), 5))}, 2)
	if _, err := io.ReadAll(f); !errors.Is(err, ErrFrames) {
		t.Errorf("a client: %v", err)
	}
	// What is spent comes back with time.
	g := ServerFrames(nil, 2).(*frames)
	g.skip, g.free, g.last = 0, 0, time.Now().Add(-time.Second)
	if !g.pass(bytes.Repeat(small, frameRate/2)) || g.free > frameRate {
		t.Errorf("after a second: %v left", g.free)
	}
}

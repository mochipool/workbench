package grpcwire

import (
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// ErrFrames: the peer sent more HTTP/2 frames than the calls of the contract need.
var ErrFrames = errors.New("the peer broke the protocol: it sent HTTP/2 frames that no call needs")

const (
	// frameBurst and frameRate, for each second, bound the frames that carry little or
	// nothing. A window update, the most frequent of them, comes for 64 KiB or more.
	frameBurst = 10_000
	frameRate  = 1_000
	// bigFrame is the payload from which a DATA frame pays for itself: the windows
	// bound those.
	bigFrame = 1 << 10

	frameHead   = 9  // RFC 9113 section 4.1
	clientMagic = 24 // section 3.4
)

// frames is a connection that counts the frames which arrive on it, before gRPC reads
// them. gRPC answers a call that it refuses by itself, and keeps each answer until it
// is written: a peer that sends such calls and does not read makes it hold thousands
// of bytes for each ten it sent.
type frames struct {
	net.Conn
	calls int // HEADERS and CONTINUATION frames that may still come
	free  float64
	last  time.Time

	skip int // bytes before the next head
	head [frameHead]byte
	have int
}

// ServerFrames is what a server gives gRPC after the hello: a client begins at most
// that many calls on it, the refused ones included.
//
// spec: SPO-Xpeerlink-SEC-865
func ServerFrames(c net.Conn, calls int) net.Conn {
	return &frames{Conn: c, calls: calls, free: frameBurst, last: time.Now(), skip: clientMagic}
}

// ClientFrames is the same for a client: a server sends headers and trailers for each
// call.
//
// spec: SPO-Xpeerlink-SEC-865
func ClientFrames(c net.Conn, calls int) net.Conn {
	return &frames{Conn: c, calls: 2 * calls, free: frameBurst, last: time.Now()}
}

func (f *frames) Read(p []byte) (int, error) {
	n, err := f.Conn.Read(p)
	if !f.pass(p[:n]) {
		if a, ok := f.Conn.(interface{ Abort(error) }); ok {
			a.Abort(ErrFrames)
		} else {
			f.Conn.Close()
		}
		return 0, ErrFrames
	}
	return n, err
}

// pass follows the frames in b, which ends anywhere in one.
func (f *frames) pass(b []byte) bool {
	now := time.Now()
	f.free = min(frameBurst, f.free+now.Sub(f.last).Seconds()*frameRate)
	f.last = now
	for len(b) > 0 {
		if f.skip > 0 {
			n := min(f.skip, len(b))
			f.skip, b = f.skip-n, b[n:]
			continue
		}
		n := copy(f.head[f.have:], b)
		f.have, b = f.have+n, b[n:]
		if f.have < frameHead {
			return true
		}
		f.have = 0
		f.skip = int(binary.BigEndian.Uint32(f.head[:4]) >> 8)
		switch f.head[3] {
		case 0: // DATA
			if f.skip >= bigFrame {
				continue
			}
		case 1, 9: // HEADERS, CONTINUATION
			if f.calls--; f.calls < 0 {
				return false
			}
		}
		if f.free--; f.free < 0 {
			return false
		}
	}
	return true
}

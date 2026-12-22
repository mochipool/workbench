package peerlink

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	domain "github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/streamport"
)

// A frame is a type byte, a big-endian uint32 length and the payload.
const (
	frameHello    byte = 1 // a sealed LinkHello; the first frame of each side, and only that
	frameEnvelope byte = 2 // a sealed envelope
	frameAck      byte = 3 // the SHA-256 of an envelope that was handled
	frameDecline  byte = 4 // the SHA-256 of an envelope that could not be processed now
	framePing     byte = 5 // empty; keeps the connection known to be alive
)

const (
	headerLen = 5
	// maxHello bounds the first frame: it comes from a peer that has proved only
	// a node key.
	maxHello = 8 << 10
	// window is how many envelopes one side may have sent and not seen answered.
	window = 4
	// chunk is written under one write deadline, so that a slow path that moves is
	// not taken for a dead one.
	chunk = 16 << 10
)

var (
	errProtocol = errors.New("peer link: the peer broke the protocol")
	errGone     = errors.New("the connection ended")
)

// frameLimit is the largest payload of a frame type after the handshake.
func frameLimit(t byte) (limit int, exact, ok bool) {
	switch t {
	case frameEnvelope:
		return party.MaxEnvelopeBytes, false, true
	case frameAck, frameDecline:
		return sha256.Size, true, true
	case framePing:
		return 0, true, true
	}
	return 0, false, false
}

// readFrame reads one frame. The length is checked against the type's limit
// before anything is allocated.
//
// spec: SPO-Xpeerlink-SEC-205
func readFrame(r io.Reader, limit func(byte) (int, bool, bool)) (byte, []byte, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	lim, exact, ok := limit(h[0])
	if !ok || uint64(n) > uint64(lim) || (exact && int(n) != lim) || (h[0] == frameEnvelope && n == 0) {
		return 0, nil, errProtocol
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return h[0], b, err
}

func onlyHello(t byte) (int, bool, bool) { return maxHello, false, t == frameHello }

// alive extends the read deadline before every Read, so that it bounds silence
// and not the length of a frame.
type alive struct {
	s     streamport.Stream
	quiet time.Duration
}

func (a alive) Read(p []byte) (int, error) {
	if err := a.s.SetReadDeadline(time.Now().Add(a.quiet)); err != nil {
		return 0, err
	}
	return a.s.Read(p)
}

type hash = [sha256.Size]byte

// waiter is one envelope on its way to an answer. Sends of the same bytes share
// it.
type waiter struct {
	done chan struct{}
	err  error // set before done is closed
}

// conn is one authenticated connection.
type conn struct {
	l       *Link
	p       *peer
	id      domain.ConnID
	dialler party.Fingerprint
	s       streamport.Stream

	wmu sync.Mutex // one frame at a time

	mu    sync.Mutex
	out   map[hash]*waiter // sent, not answered: at most window
	in    map[hash]bool    // received, no answer written: at most window; true once the consumer answered
	slots chan struct{}
	ended bool
	why   string
	done  chan struct{}
}

func (l *Link) newConn(p *peer, dialler party.Fingerprint, s streamport.Stream) *conn {
	return &conn{l: l, p: p, id: domain.ConnID(l.ids.Add(1)), dialler: dialler, s: s, out: map[hash]*waiter{}, in: map[hash]bool{},
		slots: make(chan struct{}, window), done: make(chan struct{})}
}

func (c *conn) write(t byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeLocked(t, payload)
}

func (c *conn) writeLocked(t byte, payload []byte) error {
	err := writeFrame(c.s, t, payload, c.l.cfg.WriteTimeout, c.l.cfg.AckTimeout)
	if err != nil {
		c.end("writing: "+err.Error(), false) // a frame may be cut short: nothing can follow it
	}
	return err
}

// writeFrame writes one frame: limit for each chunk, so that a dead peer is noticed
// soon, and whole for all of it, so that one that reads slowly does not hold the
// connection.
//
// spec: SPO-Xpeerlink-OUT-206
func writeFrame(s streamport.Stream, t byte, payload []byte, limit, whole time.Duration) error {
	end := time.Now().Add(whole)
	b := make([]byte, headerLen, headerLen+len(payload))
	b[0] = t
	binary.BigEndian.PutUint32(b[1:], uint32(len(payload)))
	b = append(b, payload...)
	for len(b) > 0 {
		n := min(len(b), chunk)
		at := time.Now().Add(limit)
		if at.After(end) {
			at = end
		}
		if err := s.SetWriteDeadline(at); err != nil {
			return err
		}
		if _, err := s.Write(b[:n]); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// end closes the connection once: abortively, or in order so that what was
// written still arrives.
func (c *conn) end(why string, orderly bool) {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return
	}
	c.ended, c.why = true, why
	for h, w := range c.out {
		w.err = fmt.Errorf("%w: %s", peerport.ErrNotAcknowledged, errGone)
		close(w.done)
		delete(c.out, h)
	}
	close(c.done)
	c.mu.Unlock()
	if orderly {
		c.s.Close()
	} else {
		streamport.Abort(c.s)
	}
	c.l.connEnded(c, why)
}

// ping writes a frame when it is due, so that the peer sees a live connection.
func (c *conn) ping() {
	t := time.NewTicker(c.l.cfg.PingEvery)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			if c.write(framePing, nil) != nil {
				return
			}
		}
	}
}

// read takes the peer's frames until the connection ends. It never waits for the
// consumer: the window bounds what it can be holding.
func (c *conn) read() {
	r := alive{c.s, c.l.cfg.Silence}
	for {
		t, b, err := readFrame(r, frameLimit)
		if err == nil {
			err = c.take(t, b)
		}
		if err != nil {
			c.end(err.Error(), false)
			return
		}
	}
}

func (c *conn) take(t byte, b []byte) error {
	switch t {
	case framePing:
		return nil
	case frameEnvelope:
		h := sha256.Sum256(b)
		c.mu.Lock()
		if _, twice := c.in[h]; twice || len(c.in) >= window {
			c.mu.Unlock()
			return errProtocol
		}
		c.in[h] = false
		c.mu.Unlock()
		c.l.enqueue(queued{c: c, h: h, env: b})
		return nil
	default: // an answer
		c.mu.Lock()
		defer c.mu.Unlock()
		w := c.out[hash(b)]
		if w == nil {
			return errProtocol // an answer to nothing that was asked
		}
		if t == frameDecline {
			w.err = fmt.Errorf("%w: it could not process it now", peerport.ErrNotAcknowledged)
		}
		close(w.done)
		delete(c.out, hash(b))
		<-c.slots
		return nil
	}
}

// answerWait is how long an answer may hold the consumer, who handles the envelopes
// of every peer: a peer that does not read gets its answer written beside.
const answerWait = 250 * time.Millisecond

// answer ends one delivery.
//
// spec: SPO-Xpeerlink-OUT-206
func (c *conn) answer(t byte, h hash) error {
	c.mu.Lock()
	answered, open := c.in[h]
	if !open || answered || c.ended {
		c.mu.Unlock()
		return errGone
	}
	c.in[h] = true // keeps its place in the window until the answer is written
	c.mu.Unlock()
	wrote := make(chan error, 1)
	go func() {
		c.wmu.Lock()
		defer c.wmu.Unlock()
		c.mu.Lock()
		delete(c.in, h)
		ended := c.ended
		c.mu.Unlock()
		if ended {
			wrote <- errGone
			return
		}
		wrote <- c.writeLocked(t, h[:])
	}()
	late := time.NewTimer(answerWait)
	defer late.Stop()
	select {
	case err := <-wrote:
		return err
	case <-late.C:
		return nil
	}
}

// deliver sends env and waits for the answer, AckTimeout at most, the time of the
// writing and of the frames before it included. The writing goes on beside it: what
// it has begun ends within writeFrame's own limits, or with the connection.
//
// spec: SPO-Xpeerlink-OUT-202, SPO-Xpeerlink-OUT-206
func (c *conn) deliver(done <-chan struct{}, ctxErr func() error, env []byte) error {
	h := sha256.Sum256(env)
	limit := time.NewTimer(c.l.cfg.AckTimeout)
	defer limit.Stop()
	late := fmt.Errorf("%w: no answer in time", peerport.ErrNotAcknowledged)
	c.mu.Lock()
	w := c.out[h]
	c.mu.Unlock()
	if w == nil {
		select {
		case c.slots <- struct{}{}:
		case <-c.done:
			return ports.ErrNoRoute
		case <-done:
			return ctxErr()
		case <-limit.C:
			return late
		}
		c.mu.Lock()
		switch {
		case c.ended:
			c.mu.Unlock()
			return ports.ErrNoRoute
		case c.out[h] != nil: // another Send of the same bytes was quicker
			w = c.out[h]
			<-c.slots
			c.mu.Unlock()
		default:
			w = &waiter{done: make(chan struct{})}
			c.out[h] = w
			c.mu.Unlock()
			sent := slices.Clone(env)                        // the writing may outlast this call
			go func() { _ = c.write(frameEnvelope, sent) }() // a failure ends the connection, and w with it
		}
	}
	select {
	case <-w.done:
		return w.err
	case <-done:
		return ctxErr() // w stays: the answer may still come, and frees its place
	case <-limit.C:
		return late
	}
}

package peerlink

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire"
	pb "github.com/mochipool/workbench/spo/internal/adapters/grpcwire/peerlinkv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	domain "github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
	"github.com/mochipool/workbench/spo/internal/ports/streamport"
)

const (
	// window is how many envelopes one side may have sent and not seen answered.
	window = 4
	// answerWait is how long an answer may hold the consumer, who handles the
	// envelopes of every peer: a peer that does not read gets its answer written
	// beside.
	answerWait = 250 * time.Millisecond
	// goodbye bounds the orderly end of a connection.
	goodbye = time.Second
)

var (
	errProtocol = errors.New("peer link: the peer broke the protocol")
	errGone     = errors.New("the connection ended")
	errEnded    = errors.New("the peer ended the connection")
	errSlow     = errors.New("the peer reads too slowly")
	errNoCalls  = errors.New("the peer said hello and then nothing")
)

// outgoing carries the envelopes of this device and brings their receipts, incoming
// the other way round. Which call of the service is which depends on who dialled;
// nothing after that does.
type (
	outgoing interface {
		Send(*pb.Envelope) error
		Recv() (*pb.Receipt, error)
	}
	incoming interface {
		Send(*pb.Receipt) error
		Recv() (*pb.Envelope, error)
	}
)

type hash = [sha256.Size]byte

// waiter is one envelope on its way to an answer. Sends of the same bytes share
// it.
type waiter struct {
	done chan struct{}
	err  error // set before done is closed
	slow *time.Timer
}

func (w *waiter) finish(err error) {
	w.slow.Stop()
	w.err = err
	close(w.done)
}

// conn is one connection, authenticated once it was offered to the link.
type conn struct {
	l       *Link
	p       *peer
	id      domain.ConnID
	dialler party.Fingerprint
	w       *grpcwire.Conn
	release func() // gives the place of its handshake back; once

	ready chan struct{} // closed when both calls are there
	omu   sync.Mutex    // one envelope at a time; guards out
	out   outgoing
	imu   sync.Mutex // one receipt at a time; guards in
	in    incoming

	opened atomic.Int32 // calls that the peer began, the refused ones too

	takes   atomic.Bool                 // the peer takes activities
	said    atomic.Pointer[domain.Said] // what it said last
	tmu     sync.Mutex
	next    *domain.Activity // to be said
	telling bool

	mu      sync.Mutex
	calls   int              // of the two, attached
	quiet   int              // of the two, ended in order by the peer
	sent    map[hash]*waiter // not answered: at most window
	got     map[hash]bool    // no answer written: at most window; true once the consumer answered
	slots   chan struct{}
	ended   bool
	done    chan struct{} // closed with ended
	leaving bool
	bye     chan struct{} // closed: this side will send nothing more
	drained chan struct{} // closed when the peer will send nothing more
}

func (l *Link) newConn(p *peer, dialler party.Fingerprint, s streamport.Stream, release func()) *conn {
	c := &conn{l: l, p: p, id: domain.ConnID(l.ids.Add(1)), dialler: dialler, release: sync.OnceFunc(release), ready: make(chan struct{}),
		sent: map[hash]*waiter{}, got: map[hash]bool{}, slots: make(chan struct{}, window),
		done: make(chan struct{}), bye: make(chan struct{}), drained: make(chan struct{})}
	c.w = grpcwire.NewConn(s, l.cfg.Silence, l.cfg.WriteTimeout, func(cause error) { c.release(); c.stop(cause.Error()) })
	return c
}

// attach gives the connection one of its two calls. Each is made once.
func (c *conn) attach(set func() bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended || !set() {
		return false
	}
	if c.calls++; c.calls == calls {
		close(c.ready)
	}
	return true
}

func (c *conn) attachOut(s outgoing) bool {
	c.omu.Lock()
	defer c.omu.Unlock()
	return c.attach(func() bool {
		if c.out != nil {
			return false
		}
		c.out = s
		return true
	})
}

func (c *conn) attachIn(s incoming) bool {
	c.imu.Lock()
	defer c.imu.Unlock()
	return c.attach(func() bool {
		if c.in != nil {
			return false
		}
		c.in = s
		return true
	})
}

// stop marks the connection as ended, once: the peer is offline and every waiting
// Send returns. The stream stays as it is.
func (c *conn) stop(why string) {
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return
	}
	c.ended = true
	for h, w := range c.sent {
		w.finish(fmt.Errorf("%w: %w", peerport.ErrNotAcknowledged, errGone))
		delete(c.sent, h)
	}
	close(c.done)
	c.mu.Unlock()
	c.l.connEnded(c, why)
}

// end closes the connection at once.
func (c *conn) end(why error) {
	c.stop(why.Error())
	c.w.Abort(why)
}

// leave closes the connection in order, so that an answer just written still
// arrives: both calls end first, and the stream after them. It takes goodbye at
// most.
func (c *conn) leave(why string) {
	c.stop(why)
	c.mu.Lock()
	first := !c.leaving
	if first {
		c.leaving = true
		close(c.bye)
	}
	c.mu.Unlock()
	if !first {
		<-c.w.Closed()
		return
	}
	late := time.NewTimer(goodbye)
	defer late.Stop()
	peer := (<-chan struct{})(nil) // the dialler closes the stream, when both sides said goodbye
	if c.dialler != c.p.fp {
		peer = c.drained
		go c.closeSends()
	}
	select {
	case <-peer:
	case <-c.w.Closed():
	case <-late.C:
	}
	c.w.Close()
}

// closeSends ends the dialler's side of both calls, behind what is being written.
func (c *conn) closeSends() {
	type closer interface{ CloseSend() error }
	c.omu.Lock()
	if s, ok := c.out.(closer); ok {
		s.CloseSend()
	}
	c.omu.Unlock()
	c.imu.Lock()
	if s, ok := c.in.(closer); ok {
		s.CloseSend()
	}
	c.imu.Unlock()
}

// reason is why a call failed, in this side's words.
func (c *conn) reason(err error) error {
	if errors.Is(err, errProtocol) {
		return err
	}
	return grpcwire.Reason(c.w, err)
}

// read takes what the peer sends on one call until it ends. It never waits for the
// consumer: the window bounds what it can be holding.
func read[M any](c *conn, recv func() (M, error), take func(M) error) {
	for {
		m, err := recv()
		if errors.Is(err, io.EOF) {
			c.quietNow()
			return
		}
		if err == nil {
			err = take(m)
		}
		if err != nil {
			// The return of a handler ends its reader too, while the last answers are
			// still on their way: leave closes the connection.
			if !c.isLeaving() {
				c.end(c.reason(err))
			}
			return
		}
	}
}

func (c *conn) isLeaving() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leaving
}

// quietNow notes that the peer ended one call in order. The other one still may hold
// an answer: the connection ends when both have ended, or soon.
func (c *conn) quietNow() {
	c.mu.Lock()
	c.quiet++
	n := c.quiet
	if n == calls {
		close(c.drained)
	}
	c.mu.Unlock()
	if n == 1 {
		time.AfterFunc(goodbye, func() { c.end(errEnded) })
		return
	}
	c.leave(errEnded.Error())
}

// activityHeader is how a side says, in the headers of Deliver, that it takes
// activities. A version that does not know it reads past it.
const activityHeader = "spo-activity"

func saysActivity(md metadata.MD) bool { return slices.Equal(md.Get(activityHeader), []string{"1"}) }

// tell sends an activity beside the mail: the newest one, after what is being written.
func (c *conn) tell(a domain.Activity) {
	if !c.takes.Load() {
		return
	}
	c.tmu.Lock()
	defer c.tmu.Unlock()
	c.next = &a
	if c.telling {
		return
	}
	c.telling = true
	go func() {
		for {
			c.omu.Lock()
			c.tmu.Lock()
			a := c.next
			c.next = nil
			if a == nil {
				c.telling = false
				c.tmu.Unlock()
				c.omu.Unlock()
				return
			}
			c.tmu.Unlock()
			if c.out != nil {
				m := &pb.Activity{Doing: pb.Activity_Doing(a.Doing)}
				if a.About != [16]byte{} {
					m.About = a.About[:]
				}
				if err := c.out.Send(&pb.Envelope{Activity: m}); err != nil {
					c.end(c.reason(err))
				}
			}
			c.omu.Unlock()
		}
	}()
}

// takeActivity keeps what the peer said, in memory and only until it says something
// else.
//
// spec: SPO-Xpeerlink-SEC-214
func (c *conn) takeActivity(m *pb.Activity) error {
	var a domain.Activity
	if n := len(m.GetAbout()); n != 0 && n != len(a.About) || m.GetDoing() < 0 || m.GetDoing() > pb.Activity_DOING_SIGNING {
		return errProtocol
	}
	a.Doing = domain.Doing(m.GetDoing())
	copy(a.About[:], m.GetAbout())
	if !c.l.cfg.Activity || !a.Valid() {
		return errProtocol
	}
	c.said.Store(&domain.Said{Activity: a, At: time.Now()})
	return nil
}

func (c *conn) takeEnvelope(m *pb.Envelope) error {
	b := m.GetSealed()
	if m.GetActivity() != nil {
		if len(b) != 0 {
			return errProtocol
		}
		return c.takeActivity(m.GetActivity())
	}
	if len(b) == 0 || len(b) > party.MaxEnvelopeBytes {
		return errProtocol
	}
	h := sha256.Sum256(b)
	c.mu.Lock()
	if c.ended {
		c.mu.Unlock()
		return nil
	}
	if _, twice := c.got[h]; twice || len(c.got) >= window {
		c.mu.Unlock()
		return errProtocol
	}
	c.got[h] = false
	c.mu.Unlock()
	c.l.enqueue(queued{c: c, h: h, env: b})
	return nil
}

func (c *conn) takeReceipt(m *pb.Receipt) error {
	var answer error
	switch m.GetOutcome() {
	case pb.Receipt_OUTCOME_HANDLED:
	case pb.Receipt_OUTCOME_DECLINED:
		answer = fmt.Errorf("%w: it could not process it now", peerport.ErrNotAcknowledged)
	default:
		return errProtocol
	}
	if len(m.GetEnvelopeSha256()) != sha256.Size {
		return errProtocol
	}
	h := hash(m.GetEnvelopeSha256())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return nil
	}
	w := c.sent[h]
	if w == nil {
		return errProtocol // an answer to nothing that was asked
	}
	w.finish(answer)
	delete(c.sent, h)
	<-c.slots
	return nil
}

// answer ends one delivery.
//
// spec: SPO-Xpeerlink-OUT-206
func (c *conn) answer(outcome pb.Receipt_Outcome, h hash) error {
	c.mu.Lock()
	answered, open := c.got[h]
	if !open || answered || c.ended {
		c.mu.Unlock()
		return errGone
	}
	c.got[h] = true // keeps its place in the window until the answer is written
	c.mu.Unlock()
	wrote := make(chan error, 1)
	go func() {
		c.imu.Lock()
		defer c.imu.Unlock()
		c.mu.Lock()
		delete(c.got, h)
		ended := c.ended
		c.mu.Unlock()
		if ended || c.in == nil {
			wrote <- errGone
			return
		}
		err := c.in.Send(&pb.Receipt{EnvelopeSha256: h[:], Outcome: outcome})
		if err != nil {
			c.end(c.reason(err))
		}
		wrote <- err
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

// send writes one envelope. A failure ends the connection, and the waiter with it.
func (c *conn) send(env []byte) {
	select {
	case <-c.ready:
	case <-c.done:
		return
	}
	c.omu.Lock()
	defer c.omu.Unlock()
	if c.out == nil {
		return
	}
	if err := c.out.Send(&pb.Envelope{Sealed: env}); err != nil {
		c.end(c.reason(err))
	}
}

// deliver sends env and waits for the answer, AckTimeout at most, the time of the
// writing and of what was written before it included. The writing goes on beside it.
// An envelope that has not left after AckTimeout ends the connection: gRPC keeps
// what a peer does not read, and a peer that reads a byte now and then would hold it
// for ever.
//
// spec: SPO-Xpeerlink-OUT-202, SPO-Xpeerlink-OUT-206
func (c *conn) deliver(done <-chan struct{}, ctxErr func() error, env []byte) error {
	h := sha256.Sum256(env)
	limit := time.NewTimer(c.l.cfg.AckTimeout)
	defer limit.Stop()
	late := fmt.Errorf("%w: no answer in time", peerport.ErrNotAcknowledged)
	c.mu.Lock()
	w := c.sent[h]
	c.mu.Unlock()
	if w == nil {
		select {
		case c.slots <- struct{}{}:
		case <-c.done:
			return envelopeport.ErrNoRoute
		case <-done:
			return ctxErr()
		case <-limit.C:
			return late
		}
		c.mu.Lock()
		switch {
		case c.ended:
			c.mu.Unlock()
			return envelopeport.ErrNoRoute
		case c.sent[h] != nil: // another Send of the same bytes was quicker
			w = c.sent[h]
			<-c.slots
			c.mu.Unlock()
		default:
			before, size := c.w.Written(), int64(len(env))
			w = &waiter{done: make(chan struct{}), slow: time.AfterFunc(c.l.cfg.AckTimeout, func() {
				if c.w.Written()-before < size {
					c.end(errSlow)
				}
			})}
			c.sent[h] = w
			c.mu.Unlock()
			go c.send(slices.Clone(env)) // the writing may outlast this call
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

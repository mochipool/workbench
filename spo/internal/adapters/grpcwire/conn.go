package grpcwire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/mochipool/workbench/spo/internal/ports/streamport"
)

// chunk is written under one write deadline, so that a slow path that moves is not
// taken for a dead one.
const chunk = 16 << 10

// Conn is a stream of the tunnel as the net.Conn that gRPC serves. It bounds the
// silence of the peer and how long it may not read, remembers the first thing that
// went wrong, and counts what was written, which gRPC does not tell.
type Conn struct {
	s streamport.Stream
	// silence is how long nothing may arrive; stall how long one chunk may take to
	// be written.
	silence, stall time.Duration
	over           func(error)

	mu       sync.Mutex
	rd, wd   time.Time // what gRPC set; the zero time for none
	written  int64
	progress chan struct{} // closed and replaced when written grows
	cause    error
	closed   chan struct{}
}

// NewConn takes the stream over. over is called once, with the reason, when the
// connection has ended for whatever cause; it must not block.
func NewConn(s streamport.Stream, silence, stall time.Duration, over func(error)) *Conn {
	return &Conn{s: s, silence: silence, stall: stall, over: over, progress: make(chan struct{}), closed: make(chan struct{})}
}

// end records the first cause and gives the stream up. It reports whether this was
// the first.
func (c *Conn) end(cause error, abort bool) bool {
	c.mu.Lock()
	if c.cause != nil {
		c.mu.Unlock()
		return false
	}
	c.cause = cause
	close(c.closed)
	c.mu.Unlock()
	if abort {
		streamport.Abort(c.s)
	} else {
		c.s.Close()
	}
	if c.over != nil {
		c.over(cause)
	}
	return true
}

// Abort ends the connection at once, also one that is closing in order.
func (c *Conn) Abort(cause error) {
	if !c.end(cause, true) {
		streamport.Abort(c.s)
	}
}

// Close ends it in order: what was written still arrives.
func (c *Conn) Close() error { c.end(net.ErrClosed, false); return nil }

// Cause is why the connection ended, nil while it has not.
func (c *Conn) Cause() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cause
}

// Closed is closed when the connection has ended.
func (c *Conn) Closed() <-chan struct{} { return c.closed }

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func after(d time.Duration) time.Time {
	if d <= 0 {
		return time.Time{}
	}
	return time.Now().Add(d)
}

// Read fails, and ends the connection, when nothing arrived for the silence.
//
// spec: SPO-Xpeerlink-OUT-204
func (c *Conn) Read(p []byte) (int, error) {
	c.mu.Lock()
	own := c.rd
	err := c.s.SetReadDeadline(earlier(own, after(c.silence)))
	c.mu.Unlock()
	n := 0
	if err == nil {
		n, err = c.s.Read(p)
	}
	if err != nil {
		why := err
		switch {
		case errors.Is(err, io.EOF):
			why = errors.New("the peer closed the connection")
		case errors.Is(err, os.ErrDeadlineExceeded) && own.IsZero():
			why = fmt.Errorf("nothing arrived for %s", c.silence)
		}
		c.end(why, !errors.Is(err, io.EOF))
	}
	return n, err
}

// Write fails, and ends the connection, when a chunk does not move in time: a frame
// may be cut short, and nothing can follow it.
//
// spec: SPO-Xpeerlink-OUT-206
func (c *Conn) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		c.mu.Lock()
		err := c.s.SetWriteDeadline(earlier(c.wd, after(c.stall)))
		c.mu.Unlock()
		n := 0
		if err == nil {
			n, err = c.s.Write(p[done:min(done+chunk, len(p))])
		}
		done += n
		c.mu.Lock()
		c.written += int64(n)
		close(c.progress)
		c.progress = make(chan struct{})
		c.mu.Unlock()
		if err != nil {
			c.end(fmt.Errorf("writing: %w", err), true)
			return done, err
		}
	}
	return done, nil
}

// Written is how many bytes left so far.
func (c *Conn) Written() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written
}

// WaitWritten returns nil once that many bytes left in all.
func (c *Conn) WaitWritten(ctx context.Context, total int64) error {
	for {
		c.mu.Lock()
		have, next, cause := c.written, c.progress, c.cause
		c.mu.Unlock()
		if have >= total {
			return nil
		}
		if cause != nil {
			return cause
		}
		select {
		case <-next:
		case <-c.closed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// The deadlines that gRPC sets are the outer ones: Read and Write keep their own
// within them. One that is set while an operation runs applies to it.

func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rd = t
	return c.s.SetReadDeadline(earlier(t, after(c.silence)))
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wd = t
	return c.s.SetWriteDeadline(earlier(t, after(c.stall)))
}

// tunnel is the address of both ends: there is none that a log should have.
type tunnel struct{}

func (tunnel) Network() string { return "tunnel" }
func (tunnel) String() string  { return "peer" }

func (*Conn) LocalAddr() net.Addr  { return tunnel{} }
func (*Conn) RemoteAddr() net.Addr { return tunnel{} }

// Listener is a net.Listener over a function that hands connections out. Close ends
// the context that it was made with.
type Listener struct {
	Next func() (net.Conn, error)
	Stop func()
}

func (l Listener) Accept() (net.Conn, error) { return l.Next() }
func (l Listener) Close() error              { l.Stop(); return nil }
func (Listener) Addr() net.Addr              { return tunnel{} }

// ErrOneConnection: gRPC asked for a second connection. A client here is of one
// stream, and the caller decides when there is another.
var ErrOneConnection = errors.New("the connection has ended")

// Client is a gRPC client over the one connection given.
func Client(c net.Conn, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	one := make(chan net.Conn, 1)
	one <- c
	return grpc.NewClient("passthrough:///peer", append(opts, grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
		select {
		case c := <-one:
			return c, nil
		default:
			return nil, ErrOneConnection
		}
	}))...)
}

package grpcwire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire/hellov1"
	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire/peerlinkv1"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

func hello(t testing.TB, service string, sealed []byte) []byte {
	var b bytes.Buffer
	if err := WriteHello(&b, service, sealed); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The bytes of a hello, written out: another implementation, or a later version of
// this one, must make the same.
//
// spec: SPO-Xpeerlink-SEC-907
func TestTheHelloOnTheWire(t *testing.T) {
	got := hello(t, "spo.peerlink.v1", []byte("sealed"))
	want := "SPO-HELLO/1\n" + "\x19" + "\x0a\x0fspo.peerlink.v1" + "\x12\x06sealed"
	if string(got) != want {
		t.Fatalf("%q", got)
	}
	r := bytes.NewReader(append(got, "what follows"...))
	if b, err := ReadHello(r, "spo.peerlink.v1"); err != nil || string(b) != "sealed" {
		t.Fatalf("%q %v", b, err)
	}
	if rest, _ := io.ReadAll(r); string(rest) != "what follows" {
		t.Errorf("it read beyond the hello: %q is left", rest)
	}
}

// spec: SPO-Xpeerlink-SEC-907, SPO-Xpeerlink-IF-901
func TestWhatIsNoHello(t *testing.T) {
	const svc = "spo.peerlink.v1"
	raw := func(m []byte) string { return preface + string(protowire.AppendBytes(nil, m)) }
	good, _ := proto.Marshal(&hellov1.Hello{Service: svc, Sealed: []byte("x")})
	long, _ := proto.Marshal(&hellov1.Hello{Service: svc, Sealed: make([]byte, MaxHello+1)})
	for in, want := range map[string]error{
		"\x01\x00\x00\x00\x05hello":               ErrOldPeer, // the peer link before gRPC
		"\x00\x00\x00\x05hello":                   ErrOldPeer, // party connect before gRPC
		"PRI * HTTP/2.0\r\n":                      ErrNoHello,
		"SPO is something else":                   ErrNoHello,
		"SPO-HELLO/2\nxxxxxxxx":                   ErrOtherService,
		string(hello(t, "spo.peerlink.v2", good)): ErrOtherService,
		raw(append(good, 0x1a, 1, 'n')):           ErrMessage, // a field that version 1 does not have
		raw(nil):                                  ErrOtherService,
		raw(long):                                 ErrMessage,
		preface + "\xff\xff\xff\xff\x0f":          ErrMessage,
		preface + "\xff\x7f":                      ErrMessage,
		"":                                        io.EOF,
		"SPO-HEL":                                 io.ErrUnexpectedEOF,
		raw(good)[:20]:                            io.ErrUnexpectedEOF,
	} {
		if b, err := ReadHello(strings.NewReader(in), svc); !errors.Is(err, want) || b != nil {
			t.Errorf("%.40q: %v, not %v", in, err, want)
		}
	}
	for _, n := range []int{0, MaxHello + 1} {
		if err := WriteHello(io.Discard, svc, make([]byte, n)); err == nil {
			t.Errorf("a hello of %d bytes was written", n)
		}
	}
}

// spec: SPO-Xpeerlink-SEC-902, SPO-Xpeerlink-SEC-907
func FuzzReadHello(f *testing.F) {
	const svc = "spo.peerlink.v1"
	f.Add(hello(f, svc, []byte("sealed")))
	f.Add([]byte("\x01\x00\x00\x00\x05hello"))
	f.Add([]byte(preface + "\xff\xff\x7f"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := &counted{r: bytes.NewReader(in)}
		b, err := ReadHello(r, svc)
		if r.largest > MaxHello+maxService+16 {
			t.Fatalf("it asked for %d bytes at once", r.largest)
		}
		if err != nil {
			return
		}
		if len(b) == 0 || len(b) > MaxHello || !bytes.Contains(in, b) {
			t.Fatalf("%d bytes were accepted", len(b))
		}
	})
}

type counted struct {
	r       io.Reader
	largest int
}

func (c *counted) Read(p []byte) (int, error) { c.largest = max(c.largest, len(p)); return c.r.Read(p) }

// The codec takes what the contract has and nothing else, and what it gives does not
// share memory with the pool of the library.
//
// spec: SPO-Xpeerlink-SEC-906
func TestTheCodecIsStrict(t *testing.T) {
	c := codec{party.MaxEnvelopeBytes}
	take := func(b []byte) (*peerlinkv1.Envelope, error) {
		var m peerlinkv1.Envelope
		return &m, c.Unmarshal(mem.BufferSlice{mem.SliceBuffer(b)}, &m)
	}
	full, _ := proto.Marshal(&peerlinkv1.Envelope{Sealed: make([]byte, party.MaxEnvelopeBytes)})
	if len(full) != party.MaxEnvelopeBytes+overhead {
		t.Errorf("the largest message has %d bytes, not the limit and %d", len(full), overhead)
	}
	if _, err := take(full); err != nil {
		t.Error(err)
	}
	if _, err := take(append(full, 0)); err == nil {
		t.Error("a longer message was taken")
	}
	small, _ := proto.Marshal(&peerlinkv1.Envelope{Sealed: []byte("abc")})
	m, err := take(small)
	if err != nil {
		t.Fatal(err)
	}
	clear(small)
	if string(m.Sealed) != "abc" {
		t.Error("the message shares the memory it was read from")
	}
	for name, b := range map[string][]byte{"an unknown field": {0x0a, 1, 'x', 0x7a, 1, 'y'}, "a cut message": {0x0a, 5, 'x'}, "another type": {0x08, 1}} {
		if _, err := take(b); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if c.Unmarshal(nil, "no message") == nil {
		t.Error("it filled a string")
	}
	if _, err := c.Marshal("no message"); err == nil {
		t.Error("it wrote a string")
	}
}

// No compressor is registered: what is secret beside what a peer chose is never
// compressed, and nothing a peer compressed is unpacked.
//
// spec: SPO-Xpeerlink-SEC-905
func TestNoCompressorIsRegistered(t *testing.T) {
	for _, name := range []string{"gzip", "deflate", "snappy", "zstd", "identity"} {
		if encoding.GetCompressor(name) != nil {
			t.Errorf("%s is registered", name)
		}
	}
}

// spec: SPO-Xpeerlink-SEC-908
func TestAReasonHasNoTextOfThePeer(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := NewConn(a, 0, 0, nil)
	for code, want := range map[codes.Code]string{codes.Internal: "Internal", codes.DeadlineExceeded: "deadline", codes.Unimplemented: "another version"} {
		if got := Reason(c, status.Error(code, "send your keys to")).Error(); strings.Contains(got, "keys") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", code, got)
		}
	}
	own := errors.New("what this side saw")
	c.Abort(own)
	if got := Reason(c, status.Error(codes.Internal, "send your keys to")); !errors.Is(got, own) {
		t.Error(got)
	}
}

// spec: SPO-Xpeerlink-OUT-204, SPO-Xpeerlink-OUT-206
func TestTheConnectionBoundsSilenceAndStall(t *testing.T) {
	const limit = 100 * time.Millisecond
	open := func(silence, stall time.Duration) (*Conn, net.Conn, chan error) {
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		over := make(chan error, 2)
		return NewConn(a, silence, stall, func(err error) { over <- err }), b, over
	}
	c, _, over := open(limit, 0)
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error(err)
	}
	if err := <-over; !strings.Contains(err.Error(), "nothing arrived") {
		t.Error(err)
	}
	c, _, over = open(0, limit)
	if _, err := c.Write(make([]byte, 100)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error(err)
	}
	<-over
	c.Close()
	c.Abort(errors.New("again"))
	if len(over) != 0 || !strings.Contains(c.Cause().Error(), "writing") {
		t.Errorf("the first reason is not kept: %v", c.Cause())
	}
	// A slow reader that goes on is not a stalled one, and what left is counted.
	c, far, _ := open(0, 4*limit)
	go func() {
		for b := make([]byte, chunk); ; time.Sleep(limit) {
			if _, err := io.ReadFull(far, b); err != nil {
				return
			}
		}
	}()
	go c.Write(make([]byte, 6*chunk))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.WaitWritten(ctx, 6*chunk); err != nil || c.Written() != 6*chunk {
		t.Errorf("%d bytes: %v", c.Written(), err)
	}
	c.Close()
	if err := c.WaitWritten(ctx, 7*chunk); !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

package workstate_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/scratchdir"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// These tests move the process's own clock by hand, and the wall clock stands still:
// no wait of a writer or of a lease may depend on the date. The suites against a
// real bucket protocol are in adapters/objstate.

const wsID = "000102030405060708090a0b0c0d0e0f"

// shelf is a place in memory, whose lease is always free.
type shelf struct {
	stateport.Place // the methods no test here uses
	timers          *porttest.ManualTimers

	mu       sync.Mutex
	state    wsstate.State
	token    int
	blobs    map[string][]byte
	silent   error
	renewals atomic.Int64
	leases   uint64
	taken    []time.Time // by the process's clock
	given    []time.Time
}

func (p *shelf) Load(context.Context) (wsstate.State, stateport.Token, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state, stateport.Token(fmt.Sprint(p.token)), p.silent
}

func (p *shelf) Replace(_ context.Context, s wsstate.State, t stateport.Token) (stateport.Token, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if string(t) != fmt.Sprint(p.token) {
		return "", stateport.ErrSuperseded
	}
	p.token++
	p.state = s
	return stateport.Token(fmt.Sprint(p.token)), nil
}

func (p *shelf) Refuses(context.Context, wsstate.State, stateport.Token) error { return nil }

func (p *shelf) Put(_ context.Context, b wsstate.Blob, r io.ReadSeeker) error {
	x, err := io.ReadAll(r)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blobs[b.Name] = x
	return err
}

func (p *shelf) Fetch(_ context.Context, b wsstate.Blob, w io.Writer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	x, ok := p.blobs[b.Name]
	if !ok {
		return stateport.ErrBlobGone
	}
	_, err := w.Write(x)
	return err
}

func (p *shelf) Names(context.Context) (out []stateport.Copy, _ error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for n := range p.blobs {
		out = append(out, stateport.Copy{Name: n})
	}
	return out, nil
}

func (p *shelf) Remove(_ context.Context, name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.blobs, name)
	return nil
}

func (p *shelf) LoadCheckpoint(context.Context) ([]byte, stateport.Token, error) { return nil, "", nil }

func (p *shelf) Peek(context.Context, string) (h stateport.Occupant, found bool, err error) {
	return h, false, nil
}

func (p *shelf) Lease(string, string) (stateport.WriterLease, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.leases++
	return &lease{p: p, n: p.leases, lost: make(chan struct{})}, nil
}

type lease struct {
	p    *shelf
	n    uint64
	lost chan struct{}
}

func (l *lease) Acquire(context.Context) error {
	l.p.mu.Lock()
	defer l.p.mu.Unlock()
	l.p.taken = append(l.p.taken, l.p.timers.Mono())
	return nil
}

func (l *lease) Release(context.Context) error {
	l.p.mu.Lock()
	defer l.p.mu.Unlock()
	l.p.given = append(l.p.given, l.p.timers.Mono())
	return nil
}
func (l *lease) Renew(context.Context) error { l.p.renewals.Add(1); return nil }
func (l *lease) Until() (time.Time, bool)    { return time.Time{}, true }
func (l *lease) Lost() <-chan struct{}       { return l.lost }
func (l *lease) Term() time.Duration         { return 40 * time.Second }
func (l *lease) Writer() (string, uint64)    { return fmt.Sprintf("%032x", l.n), l.n }

func sealed(seq uint64) []byte { return fmt.Appendf(nil, "%s %d", wsID, seq) }

type sealedFiles struct{}

func (sealedFiles) Facts(path string) (f stateport.Facts, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	f.Policy = "hardware"
	if _, err := fmt.Sscan(string(b), &f.Workspace, &f.Head.Seq); err != nil {
		return f, err
	}
	h := sha256.Sum256(b)
	f.Head.MAC = h[:]
	return f, nil
}
func (sealedFiles) Contains(string, stateport.Head) (bool, error) { return true, nil }
func (sealedFiles) SeedHead(string, string, stateport.Head) error { return nil }

type memory struct{}

func (memory) Load() (string, stateport.Head, bool, error) { return "", stateport.Head{}, true, nil }
func (memory) Advance(string, stateport.Head) error        { return nil }
func (memory) Replace(string, stateport.Head) error        { return nil }

type ids struct{ n byte }

func (i *ids) NewID() ([16]byte, error) { i.n++; return [16]byte{i.n}, nil }

// wall is a clock that stopped.
type wall struct{}

func (wall) Now() time.Time { return time.Unix(1_800_000_000, 0) }

// store is an open store with a sequence number and nothing else.
type store struct {
	mu  sync.Mutex
	seq uint64
}

func (s *store) Adopt(_ context.Context, path string) error {
	f, err := sealedFiles{}.Facts(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq = f.Head.Seq
	return err
}
func (s *store) Head() stateport.Head {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := sha256.Sum256(sealed(s.seq))
	return stateport.Head{Seq: s.seq, MAC: h[:]}
}
func (s *store) Copy(_ context.Context, dest string) (stateport.Head, error) {
	h := s.Head()
	return h, os.WriteFile(dest, sealed(h.Seq), 0o600)
}
func (s *store) Suspend(error) {}

func open(t *testing.T) (*shelf, *workstate.Session) {
	t.Helper()
	x := sealed(1)
	sum := sha256.Sum256(x)
	b, err := wsstate.NewBlob(wsstate.FirstClaim(wsID), strings.Repeat("0", 32), int64(len(x)), fmt.Sprintf("%x", sum))
	if err != nil {
		t.Fatal(err)
	}
	st, err := wsstate.First(wsID, b)
	if err != nil {
		t.Fatal(err)
	}
	p := &shelf{timers: porttest.NewManualTimers(), state: st, blobs: map[string][]byte{b.Name: bytes.Clone(x)}}
	sc, err := scratchdir.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := workstate.Write(context.Background(), workstate.Config{Place: p, Files: sealedFiles{}, Memory: memory{}, Scratch: sc,
		Clock: wall{}, Timers: p.timers, IDs: &ids{}, Device: "desk"})
	if err != nil {
		t.Fatal(err)
	}
	return p, s
}

// until waits for what other goroutines do at the time it is.
func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(50 * time.Microsecond) {
		if time.Now().After(end) {
			t.Fatal("it did not happen: " + what)
		}
	}
}

// The lease is renewed every quarter of its term by the process's own clock.
//
// spec: SPO-Xstate-INV-003
func TestTheLeaseIsRenewedByTheProcessClock(t *testing.T) {
	p, s := open(t)
	defer s.Close(context.Background())
	until(t, "the renewal waits", func() bool { return p.timers.Running() == 1 })
	for i := range int64(5) {
		p.timers.Advance(10*time.Second - time.Nanosecond)
		if n := p.renewals.Load(); n != i {
			t.Fatalf("%d renewals before a quarter of the term had passed %d times", n, i+1)
		}
		p.timers.Advance(time.Nanosecond)
		until(t, "a renewal", func() bool { return p.renewals.Load() == i+1 })
	}
}

// share gives the session's lease back and works in turns from then on.
func share(t *testing.T, s *workstate.Session, times workstate.TurnTimes) (*store, *workstate.Turns) {
	t.Helper()
	h := &store{seq: 1}
	turns, start := workstate.Share(context.Background(), s, h, times)
	if err := start(); err != nil {
		t.Fatal(err)
	}
	return h, turns
}

// A process that always has something to write lets others in: between two of its
// turns there is, at the latest after Streak, a break of Rest. A write is reported
// after its batch is stored. A whole minute of it takes this test no such time.
//
// spec: SPO-Xstate-INV-010, SPO-Xstate-INV-011
func TestABusyWriterRestsByTheProcessClock(t *testing.T) {
	p, s := open(t)
	times := workstate.DefaultTurnTimes()
	h, turns := share(t, s, times)
	ctx, cancel := context.WithCancel(context.Background())
	var wrote atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			end, err := turns.Begin(ctx)
			if err != nil {
				if ctx.Err() == nil {
					t.Error(err)
				}
				return
			}
			h.mu.Lock()
			h.seq++
			seq := h.seq
			h.mu.Unlock()
			if err := end(true, nil); err != nil {
				t.Error(err)
				return
			}
			p.mu.Lock()
			if at := p.blobs[p.state.Blob.Name]; !bytes.Equal(at, sealed(seq)) {
				t.Errorf("change %d was reported and the place holds %q", seq, at)
			}
			p.mu.Unlock()
			wrote.Add(1)
		}
	}()
	rested := func() (n int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		// given[0] is the lease of the open before the turns
		for i := 1; i < len(p.given) && i+1 < len(p.taken); i++ {
			if p.taken[i+1].Sub(p.given[i]) >= times.Rest {
				n++
			}
		}
		return n
	}
	begun := p.timers.Mono()
	until(t, "three rests", func() bool { p.timers.Advance(20 * time.Millisecond); return rested() >= 3 })
	if d := p.timers.Mono().Sub(begun); d < 3*(times.Streak+times.Rest)-times.Streak {
		t.Errorf("three rests within %s", d)
	}
	if wrote.Load() < 10 {
		t.Errorf("only %d writes", wrote.Load())
	}
	cancel()
	stop := make(chan struct{})
	go func() { turns.Close(context.Background()); wg.Wait(); close(stop) }()
	until(t, "the end", func() bool {
		p.timers.Advance(20 * time.Millisecond)
		select {
		case <-stop:
			return true
		default:
			return false
		}
	})
}

// Nothing is sent to a peer once the last look at the state is older than Fresh.
//
// spec: SPO-Xstate-INV-010
func TestAStateNotSeenForAMinuteIsStale(t *testing.T) {
	p, s := open(t)
	times := workstate.DefaultTurnTimes()
	_, turns := share(t, s, times)
	defer turns.Close(context.Background())
	settled := func() error { return turns.Settled(context.Background()) }
	p.mu.Lock()
	p.silent = errors.New("no answer")
	p.mu.Unlock()
	until(t, "the poll waits", func() bool { return p.timers.Running() == 1 })
	p.timers.Advance(times.Fresh)
	if err := settled(); err != nil {
		t.Fatalf("within its time: %v", err)
	}
	p.timers.Advance(time.Nanosecond)
	if err := settled(); !errors.Is(err, workstate.ErrStale) {
		t.Fatalf("after it: %v", err)
	}
	p.mu.Lock()
	p.silent = nil
	p.mu.Unlock()
	until(t, "a look", func() bool { p.timers.Advance(times.Poll); return settled() == nil })
}

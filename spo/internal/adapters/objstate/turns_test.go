package objstate_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
	"github.com/mochipool/workbench/spo/test/s3stand"
)

// text is an open store in turns: a line of words, one more with every write.
type text struct {
	t      *testing.T
	turns  *workstate.Turns
	mu     sync.Mutex
	path   string
	seq    uint64
	words  string
	body   []byte
	dead   error
	adopts int
}

func (x *text) load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f, err := files{}.Facts(path)
	if err != nil {
		return err
	}
	var seed uint64
	if h, err := os.ReadFile(path + ".head"); err == nil {
		fmt.Sscan(string(h), &seed)
	}
	if f.Head.Seq < seed {
		return errRolledBack
	}
	x.path, x.seq, x.body, x.dead = path, f.Head.Seq, b, nil
	x.words = string(b[strings.LastIndexByte(string(b), ' ')+1:])
	return nil
}

func (x *text) Adopt(_ context.Context, path string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.adopts++
	return x.load(path)
}

func (x *text) Copy(_ context.Context, dest string) (stateport.Head, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.head(), os.WriteFile(dest, x.body, 0o600)
}

func (x *text) head() stateport.Head {
	h := sha256.Sum256(x.body)
	return stateport.Head{Seq: x.seq, MAC: h[:]}
}

func (x *text) Head() stateport.Head { x.mu.Lock(); defer x.mu.Unlock(); return x.head() }
func (x *text) Suspend(why error)    { x.mu.Lock(); defer x.mu.Unlock(); x.dead = why }

func (x *text) read() (string, error) { x.mu.Lock(); defer x.mu.Unlock(); return x.words, x.dead }

func (x *text) write(ctx context.Context, word string) error {
	end, err := x.turns.Begin(ctx)
	if err != nil {
		return err
	}
	x.mu.Lock()
	if err := x.dead; err != nil {
		x.mu.Unlock()
		return end(false, err)
	}
	x.seq++
	x.words += "," + word
	x.body = sealed(wsID, "hardware", x.seq, x.words)
	x.mu.Unlock()
	return end(true, nil)
}

func fastTurns() workstate.TurnTimes {
	return workstate.TurnTimes{Quiet: 30 * time.Millisecond, Batch: 200 * time.Millisecond, Most: 64, Streak: 700 * time.Millisecond,
		Rest: 300 * time.Millisecond, Poll: 100 * time.Millisecond, Fresh: 2 * time.Second, Try: time.Hour}
}

// share opens the workspace on c and shares it.
func (c *computer) share(t *testing.T, times workstate.TurnTimes) *text {
	t.Helper()
	s := c.write(t)
	if _, err := open(t, s); err != nil {
		t.Fatal(err)
	}
	x := &text{t: t}
	if err := x.load(s.Path()); err != nil {
		t.Fatal(err)
	}
	turns, start := workstate.Share(context.Background(), s, x, times)
	x.turns = turns
	if err := start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		turns.Close(ctx)
	})
	return x
}

func uploads(w *world) (n int) {
	for _, r := range w.srv.Records() {
		if r.Op == s3stand.OpPut && strings.HasPrefix(r.Key, "stake/blobs/") {
			n++
		}
	}
	return n
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !f(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in time: %s", what)
		}
	}
}

// A process that stays open keeps nobody out: another computer opens the workspace
// at once and changes it, the first one takes the change over, and a write of its
// own waits for the other and is built on what it did.
//
// spec: SPO-Xstate-INV-010, SPO-Xstate-INV-003
func TestAnOpenSessionLeavesTheWorkspaceToOthers(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	if err := x.write(ctxT(t), "mail"); err != nil {
		t.Fatal(err)
	}
	mustRead(t, b, "one,mail")
	start := time.Now()
	s := b.write(t)
	if d := time.Since(start); d > time.Second {
		t.Errorf("the other computer waited %v", d)
	}
	if got, _ := open(t, s); got != "one,mail" {
		t.Fatalf("%q", got)
	}
	// while the other one is the writer, a write here waits and is not lost
	done := make(chan error, 1)
	go func() { done <- x.write(ctxT(t), "waited") }()
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("a write beside another writer ended: %v", err)
	default:
	}
	if err := publish(s, "hardware", 3, "one,mail,other"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the change of the other computer is seen while it still works", func() bool { got, _ := x.read(); return got == "one,mail,other" })
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	mustRead(t, b, "one,mail,other,waited")
	if fs, _ := os.ReadDir(x.path[:strings.LastIndexByte(x.path, '/')]); len(fs) > 3 {
		t.Errorf("%d working files are kept", len(fs))
	}
}

// Many changes become few uploads, and none is reported as made before the copy
// that holds it is the workspace's state.
//
// spec: SPO-Xstate-INV-011
func TestChangesAreStoredInBatches(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	before := uploads(w)
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			word := fmt.Sprintf("w%03d", i)
			held, end, err := x.turns.Hold(ctxT(t))
			if err != nil {
				t.Error(err)
				return
			}
			if err := x.write(held, word); err != nil {
				t.Error(err)
			}
			if err := end(); err != nil {
				t.Error(err)
			}
			if i%10 == 0 { // the state another computer opens now has it
				if got, err := b.read(t); err != nil || !strings.Contains(got, word) {
					t.Errorf("%s was reported as made and is not in %q (%v)", word, got, err)
				}
			}
		}()
	}
	wg.Wait()
	if n := uploads(w) - before; n > 5 {
		t.Errorf("100 changes were %d uploads", n)
	}
	// a change that may be lost does not wait, and what follows it does
	if err := x.write(ports.Soon(ctxT(t)), "soon"); err != nil {
		t.Fatal(err)
	}
	if err := x.turns.Settled(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	if got, err := b.read(t); err != nil || !strings.HasSuffix(got, ",soon") {
		t.Fatalf("%q %v", got, err)
	}
}

// When the upload fails, every change of the batch is reported as not made, nothing
// of it stays here either, and the next change is built on the state that is stored.
//
// spec: SPO-Xstate-INV-011
func TestAFailedBatchLeavesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("long: waits for real leases to run out")
	}
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	for _, f := range []s3stand.Fault{
		{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/blobs/", Count: 1},
		{Kind: s3stand.FaultStatus, Op: s3stand.OpPut, Key: "stake/blobs/", Status: 403, Code: "AccessDenied", Count: 1},
	} {
		w.srv.Inject(f)
		errs := make(chan error, 5)
		for i := range 5 {
			go func() { errs <- x.write(ctxT(t), fmt.Sprint("lost", i)) }()
		}
		failed := 0
		for range 5 {
			if err := <-errs; err != nil {
				failed++
			}
		}
		if failed == 0 {
			t.Fatal("a change was reported as made although its upload failed")
		}
		eventually(t, "the store works on the stored state again", func() bool { _, err := x.read(); return err == nil })
		got, _ := x.read()
		if n := strings.Count(got, "lost"); n > 5-failed {
			t.Fatalf("%d changes failed and the store shows %q", failed, got)
		}
		stored, err := b.read(t)
		if err != nil || strings.Count(stored, "lost") > 5-failed {
			t.Fatalf("%d changes failed and the location has %q (%v)", failed, stored, err)
		}
		if err := x.write(ctxT(t), "after"); err != nil {
			t.Fatal(err)
		}
		if stored, err = b.read(t); err != nil || !strings.HasSuffix(stored, ",after") {
			t.Fatalf("%q %v", stored, err)
		}
		s := b.write(t) // removes what this round left in the text
		if err := publish(s, "hardware", s.State().Generation*1000, "one"); err != nil {
			t.Fatal(err)
		}
		s.Close(context.Background())
		eventually(t, "the other's state", func() bool { got, _ := x.read(); return got == "one" })
	}
	// an answer that is lost for good: nobody knows, so nobody is told it worked
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpPut, Key: "stake/state", Status: 503, Code: "ServiceUnavailable"})
	if err := x.write(ctxT(t), "unknown"); err == nil {
		t.Fatal("a change of unknown outcome was reported as made")
	}
	w.srv.ClearFaults()
	if err := x.write(ctxT(t), "again"); err != nil {
		t.Fatal(err)
	}
	if got, err := b.read(t); err != nil || !strings.HasSuffix(got, ",again") {
		t.Fatalf("%q %v", got, err)
	}
}

// A process that lost the lease in the middle of a turn stores nothing, however
// long it believed it was the writer.
//
// spec: SPO-Xstate-INV-002, SPO-Xstate-INV-011
func TestATurnThatLostItsLeaseStoresNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("long: waits for real leases to run out")
	}
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	held, end, err := x.turns.Hold(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := x.write(held, "late"); err != nil {
		t.Fatal(err)
	}
	// its renewals do not arrive any more
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpPut, Key: "stake/lease", Status: 403, Code: "AccessDenied"})
	time.Sleep(2 * w.times.Term())
	w.srv.ClearFaults()
	s := b.write(t)
	if err := publish(s, "hardware", 7, "one,new"); err != nil {
		t.Fatal(err)
	}
	s.Close(context.Background())
	if err := end(); err == nil {
		t.Fatal("a change was reported as made by a writer that had lost its place")
	}
	mustRead(t, b, "one,new")
	if err := x.write(ctxT(t), "next"); err != nil {
		t.Fatal(err)
	}
	mustRead(t, b, "one,new,next")
}

// A session that always has something to write still lets the others in.
//
// spec: SPO-Xstate-INV-010
func TestABusySessionLetsOthersIn(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var wrote atomic.Int64
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if x.write(ctx, "m") == nil {
					wrote.Add(1)
				}
			}
		}()
	}
	eventually(t, "the session is busy", func() bool { return wrote.Load() > 20 })
	for range 3 {
		s := b.write(t) // within its wait of 5 s
		if err := s.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	stop()
	wg.Wait()
}

// The state is known to be current only as long as the location answers.
//
// spec: SPO-Xstate-INV-010
func TestNothingIsSettledWhileTheLocationIsSilent(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	times := fastTurns()
	times.Fresh = 300 * time.Millisecond
	x := a.share(t, times)
	if err := x.turns.Settled(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Key: "stake/state", Status: 503, Code: "ServiceUnavailable"})
	eventually(t, "the state is stale", func() bool { return errors.Is(x.turns.Settled(ctxT(t)), workstate.ErrStale) })
	w.srv.ClearFaults()
	eventually(t, "the state is current", func() bool { return x.turns.Settled(ctxT(t)) == nil })
}

// A workspace that is moved away ends the session that shares it.
//
// spec: SPO-Xstate-INV-008
func TestAMovedWorkspaceEndsTheSession(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	s := b.write(t)
	if err := s.Retire(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	s.Close(context.Background())
	select {
	case <-x.turns.Lost():
	case <-time.After(10 * time.Second):
		t.Fatal("the session goes on")
	}
	if !errors.Is(x.turns.Err(), wsstate.ErrRetired) {
		t.Fatal(x.turns.Err())
	}
	if err := x.write(ctxT(t), "x"); !errors.Is(err, wsstate.ErrRetired) {
		t.Fatal(err)
	}
}

// One session per workspace, on whichever computer: the second one is refused
// soon, with the name of the first; a crashed one is passed over; and the place says
// nothing about who may write.
//
// spec: SPO-Xstate-INV-012
func TestOneSessionPerWorkspace(t *testing.T) {
	if testing.Short() {
		t.Skip("long: waits for real leases to run out")
	}
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	p, err := workstate.TakeSession(ctxT(t), a.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := workstate.TakeSession(ctxT(t), b.config(nil)); !errors.Is(err, workstate.ErrSessionElsewhere) || !strings.Contains(err.Error(), `"desk"`) {
		t.Fatalf("a second session: %v", err)
	}
	if d := time.Since(start); d > w.times.TakeAfter() {
		t.Errorf("refused after %v", d)
	}
	b.write(t).Close(context.Background()) // a command beside it
	if err := p.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p, err = workstate.TakeSession(ctxT(t), b.config(nil)); err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	// the location is out of reach for the session: it keeps trying, and stops when
	// another one took its place
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpPut, Key: "stake/session", Status: 403, Code: "AccessDenied"})
	time.Sleep(2 * w.times.Term())
	w.srv.ClearFaults()
	q, err := workstate.TakeSession(ctxT(t), a.config(nil))
	switch {
	case err == nil: // the other computer was first
		defer q.Close(context.Background())
		select {
		case <-p.Lost():
		case <-time.After(10 * time.Second):
			t.Fatal("two sessions run")
		}
		if !strings.Contains(p.Err().Error(), `"desk"`) {
			t.Error(p.Err())
		}
	case !errors.Is(err, workstate.ErrSessionElsewhere):
		t.Fatal(err)
	}
	p.Close(context.Background())
}

// A bucket that answers a create over an object with success must not cost a session
// its place: the second one looks before it writes the first record.
//
// spec: SPO-Xobjstore-INV-700, SPO-Xstate-INV-012
func TestASessionKeepsItsPlaceWhereCreatesOverwrite(t *testing.T) {
	for name, ignore := range map[string]func(*s3stand.Bucket, bool){
		"If-None-Match":  func(b *s3stand.Bucket, v bool) { b.IgnoreIfNoneMatch = v },
		"all conditions": func(b *s3stand.Bucket, v bool) { b.IgnoreConditional = v },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a, b := w.computer("desk"), w.computer("laptop")
			a.install(t, 1, "one")
			w.srv.Do(func() { ignore(w.bkt, true) })
			p, err := workstate.TakeSession(ctxT(t), a.config(nil))
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close(context.Background())
			if q, err := workstate.TakeSession(ctxT(t), b.config(nil)); !errors.Is(err, workstate.ErrSessionElsewhere) {
				if err == nil {
					q.Close(context.Background())
				}
				t.Fatalf("a second session: %v", err)
			}
		})
	}
}

// A place that stops honouring conditional writes after the workspace came to it is
// refused at the next claim, before anything is changed on the strength of it.
//
// spec: SPO-Xstate-PRE-006
func TestConditionalWritesAreTriedAtEveryClaim(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	times := fastTurns()
	times.Try = 0
	x := a.share(t, times)
	w.srv.Do(func() { w.bkt.IgnoreConditional = true })
	if _, err := workstate.Write(ctxT(t), a.config(nil)); !errors.Is(err, stateport.ErrUnconditional) || !strings.Contains(err.Error(), "store move") {
		t.Fatalf("a writer: %v", err)
	}
	if err := x.write(ctxT(t), "x"); !errors.Is(err, stateport.ErrUnconditional) {
		t.Fatalf("an open session: %v", err)
	}
	w.srv.Do(func() { w.bkt.IgnoreConditional = false })
	mustRead(t, a, "one")
}

// A turn that changed nothing, because it found what the turn before it in the same
// batch did, ends as that batch does: a repeated envelope is not acknowledged on
// the strength of a first one that is not stored.
//
// spec: SPO-Xstate-INV-010, SPO-Xmail-INV-025
func TestATurnThatOnlyReadWaitsForWhatItRead(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	times := fastTurns()
	times.Quiet = 200 * time.Millisecond
	x := a.share(t, times)
	hold := func(write bool) func() error {
		ctx, end, err := x.turns.Hold(ctxT(t))
		if err != nil {
			t.Fatal(err)
		}
		if write {
			if err := x.write(ctx, "mail"); err != nil {
				t.Fatal(err)
			}
		} else if got, _ := x.read(); got != "one,mail" {
			t.Fatalf("read %q", got)
		}
		return end
	}
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/blobs/"})
	first := hold(true)
	repeat := hold(false)
	out := make(chan error, 2)
	go func() { out <- first() }()
	go func() { out <- repeat() }()
	for range 2 {
		if err := <-out; err == nil {
			t.Error("a turn succeeded on a change that was not stored")
		}
	}
	w.srv.ClearFaults()
}

// A write that is in the copy of this process already, and that its writer has not
// reported yet, counts as well: who read it meanwhile waits for the batch.
//
// spec: SPO-Xstate-INV-010, SPO-Xmail-INV-025
func TestATurnThatReadAnUnreportedWriteWaitsForIt(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/blobs/"})
	defer w.srv.ClearFaults()
	first, err := x.turns.Begin(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	_, end, err := x.turns.Hold(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	x.mu.Lock() // the commit of the first; its end comes later
	x.seq++
	x.words += ",mail"
	x.body = sealed(wsID, "hardware", x.seq, x.words)
	x.mu.Unlock()
	out := make(chan error, 1)
	go func() { out <- end() }()
	select {
	case err := <-out:
		t.Errorf("the turn ended (%v) before what it read was stored", err)
		out <- errors.New("ended")
	case <-time.After(100 * time.Millisecond):
	}
	if err := first(true, nil); err == nil {
		t.Error("a write succeeded that was not stored")
	}
	if err := <-out; err == nil {
		t.Error("a turn succeeded on a change that was not stored")
	}
}

// After a batch that failed, nothing is settled until this process works on the
// stored state again: what was read from the failed batch must not leave.
//
// spec: SPO-Xstate-INV-011, SPO-Xmail-INV-025
func TestNothingIsSettledAfterAFailedBatch(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/blobs/"})
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpGet, Key: "stake/blobs/", Status: 503, Code: "ServiceUnavailable"})
	if err := x.write(ctxT(t), "lost"); err == nil {
		t.Fatal("a write succeeded that was not stored")
	}
	if err := x.turns.Settled(ctxT(t)); !errors.Is(err, workstate.ErrStale) {
		t.Errorf("settled on a batch that failed: %v", err)
	}
	w.srv.ClearFaults()
	eventually(t, "the state is current", func() bool { return x.turns.Settled(ctxT(t)) == nil })
	if got, err := x.read(); err != nil || got != "one" {
		t.Errorf("%q %v", got, err)
	}
}

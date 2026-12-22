package objstate_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objlease"
	"github.com/mochipool/workbench/spo/internal/adapters/objstate"
	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3"
	"github.com/mochipool/workbench/spo/internal/adapters/scratchdir"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports/porttest"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
	"github.com/mochipool/workbench/spo/test/s3stand"
)

// These tests drive the use case (app/workstate) on the real adapter, the real
// lease in real time (shortened) and the S3 stand-in, honest and hostile. A
// "sealed file" here is a line of text; cmd/spo runs the same on the real store.

const bucket = "bkt"

var wsID = strings.Repeat("ab", 16)

// world is a bucket several computers use.
type world struct {
	t     *testing.T
	srv   *s3stand.Server
	bkt   *s3stand.Bucket
	ca    string
	times objlease.Times
	n     int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, srv: s3stand.New(), times: objlease.Times{Duration: 1500 * time.Millisecond, Margin: 500 * time.Millisecond,
		Drain: 600 * time.Millisecond, Poll: 50 * time.Millisecond, RequestTimeout: 500 * time.Millisecond}}
	t.Cleanup(w.srv.Close)
	w.bkt = w.srv.AddBucket(&s3stand.Bucket{Name: bucket, RequireConditionalPut: true})
	w.ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(w.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if u := w.srv.UnconditionalPuts(); len(u) != 0 {
			t.Errorf("unconditional puts: %+v", u)
		}
	})
	return w
}

// computer is one computer: its memory and its own principal.
type computer struct {
	w     *world
	name  string
	place *objstate.Place
	mem   *memory
	mu    sync.Mutex
	notes []string
}

func (w *world) computer(name string) *computer {
	w.t.Helper()
	w.n++
	id := fmt.Sprintf("ASIATEST%012d", w.n)
	w.srv.AddPrincipal(&s3stand.Principal{AccessKeyID: id, Secret: "secret-" + id, Token: "token-" + id, Prefix: "stake/"})
	env := map[string]string{"AWS_REGION": s3stand.Region, "AWS_ENDPOINT_URL": w.srv.URL, "AWS_CA_BUNDLE": w.ca,
		"AWS_ACCESS_KEY_ID": id, "AWS_SECRET_ACCESS_KEY": "secret-" + id, "AWS_SESSION_TOKEN": "token-" + id,
		"AWS_CREDENTIAL_EXPIRATION": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	s, err := s3.New(context.Background(), bucket, "stake", s3.WithGetenv(func(k string) string { return env[k] }), s3.WithMaxAttempts(1))
	if err != nil {
		w.t.Fatal(err)
	}
	p, err := objstate.New(objstate.Config{Client: s.Client(), Objects: s, Prefix: s.Prefix(), Times: w.times})
	if err != nil {
		w.t.Fatal(err)
	}
	return &computer{w: w, name: name, place: p, mem: &memory{}}
}

func (c *computer) config(p stateport.Place) workstate.Config {
	c.w.t.Helper()
	sc, err := scratchdir.Open(c.w.t.TempDir())
	if err != nil {
		c.w.t.Fatal(err)
	}
	if p == nil {
		p = c.place
	}
	return workstate.Config{Place: p, Files: files{}, Memory: c.mem, Scratch: sc, Clock: realClock{}, Timers: porttest.RealTimers{}, IDs: testIDs{}, Device: c.name, Wait: 5 * time.Second,
		Note: func(s string) { c.mu.Lock(); c.notes = append(c.notes, s); c.mu.Unlock() }}
}

func (c *computer) noted() string { return strings.Join(c.notes, "\n") }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

type testIDs struct{}

func (testIDs) NewID() (id [16]byte, err error) { _, err = rand.Read(id[:]); return id, err }

type memory struct {
	mu    sync.Mutex
	ws    string
	h     stateport.Head
	found bool
}

func (m *memory) Load() (string, stateport.Head, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ws, m.h, m.found, nil
}

func (m *memory) Advance(ws string, h stateport.Head) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.found || m.h.Seq < h.Seq {
		m.ws, m.h, m.found = ws, h, true
	}
	return nil
}

func (m *memory) Replace(ws string, h stateport.Head) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ws, m.h, m.found = ws, h, true
	return nil
}

// files reads the test's sealed files: "sealed <ws> <policy> <seq> <text>".
type files struct{}

func sealed(ws, policy string, seq uint64, text string) []byte {
	return fmt.Appendf(nil, "sealed %s %s %d %s", ws, policy, seq, text)
}

func (files) Facts(path string) (stateport.Facts, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return stateport.Facts{}, err
	}
	var f stateport.Facts
	var text string
	if _, err := fmt.Sscanf(string(b), "sealed %s %s %d %s", &f.Workspace, &f.Policy, &f.Head.Seq, &text); err != nil {
		return stateport.Facts{}, errors.New("not sealed")
	}
	h := sha256.Sum256(b)
	f.Head.MAC = h[:]
	return f, nil
}

// Contains: a state has every earlier head, except that one whose text starts with
// "fork" has only its own.
func (files) Contains(path string, h stateport.Head) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	f, err := files{}.Facts(path)
	if err != nil {
		return false, err
	}
	if f.Head.Seq == h.Seq {
		return bytes.Equal(f.Head.MAC, h.MAC), nil
	}
	return f.Head.Seq > h.Seq && !bytes.Contains(b, []byte(" fork")), nil
}

func (files) SeedHead(path, ws string, h stateport.Head) error {
	return os.WriteFile(path+".head", fmt.Appendf(nil, "%d", h.Seq), 0o600)
}

// open is what the store does with the working copy: refuse a file behind the
// seeded head, then report the head.
func open(t *testing.T, s *workstate.Session) (string, error) {
	t.Helper()
	b, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	f, err := files{}.Facts(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	var seed uint64
	if h, err := os.ReadFile(s.Path() + ".head"); err == nil {
		fmt.Sscan(string(h), &seed)
	}
	if f.Head.Seq < seed {
		return "", errRolledBack
	}
	if err := s.Opened(context.Background(), f.Head); err != nil {
		t.Fatal(err)
	}
	return string(b[bytes.LastIndexByte(b, ' ')+1:]), nil
}

var errRolledBack = errors.New("older than the recorded state")

func publish(s *workstate.Session, policy string, seq uint64, text string) error {
	body := sealed(wsID, policy, seq, text)
	h := sha256.Sum256(body)
	return s.Publish(context.Background(), stateport.Head{Seq: seq, MAC: h[:]}, func(_ context.Context, dest string) error {
		return os.WriteFile(dest, body, 0o600)
	})
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (c *computer) install(t *testing.T, seq uint64, text string) {
	t.Helper()
	cfg := c.config(nil)
	put(t, cfg, "in.spo", sealed(wsID, "hardware", seq, text))
	f, _ := files{}.Facts(cfg.Scratch.Path("in.spo"))
	if err := workstate.At(c.place, cfg.Scratch, cfg.IDs).Install(ctxT(t), "in.spo", f); err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, cfg workstate.Config, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(cfg.Scratch.Path(name), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (c *computer) write(t *testing.T) *workstate.Session {
	t.Helper()
	s, err := workstate.Write(ctxT(t), c.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(context.Background()) })
	return s
}

func (c *computer) read(t *testing.T) (string, error) {
	t.Helper()
	s, err := workstate.Read(ctxT(t), c.config(nil))
	if err != nil {
		return "", err
	}
	defer s.Close(context.Background())
	return open(t, s)
}

func mustRead(t *testing.T, c *computer, want string) {
	t.Helper()
	if got, err := c.read(t); err != nil || got != want {
		t.Fatalf("%s reads %q (%v), want %q", c.name, got, err, want)
	}
}

func (w *world) blobs() []string {
	cs, err := w.computer("lister").place.Names(context.Background())
	if err != nil {
		w.t.Fatal(err)
	}
	var n []string
	for _, c := range cs {
		if c.At.IsZero() {
			w.t.Errorf("%s has no time", c.Name)
		}
		n = append(n, c.Name)
	}
	return n
}

// A change made on one computer is what the next one opens; one sealed copy is
// kept, and the bucket holds the pointer, the lease and that copy, nothing else.
//
// spec: SPO-Xstate-INV-001, SPO-Xstate-INV-004, SPO-Xstate-IF-001
func TestAChangeIsSeenOnAnotherComputer(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	s := a.write(t)
	if got, err := open(t, s); err != nil || got != "one" {
		t.Fatalf("%q %v", got, err)
	}
	if err := publish(s, "hardware", 2, "two"); err != nil {
		t.Fatal(err)
	}
	if err := publish(s, "hardware", 3, "three"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s2 := b.write(t) // released: taken at once
	if d := time.Since(start); d > time.Second {
		t.Errorf("a released workspace took %v to open", d)
	}
	if got, _ := open(t, s2); got != "three" {
		t.Fatalf("read %q", got)
	}
	if !strings.Contains(b.noted(), "no record of this workspace") {
		t.Errorf("a new computer is not told what it cannot detect: %q", b.noted())
	}
	if n := w.blobs(); len(n) != 1 || n[0] != s2.State().Blob.Name {
		t.Fatalf("blobs %v", n)
	}
	for _, r := range w.srv.Records() {
		if r.Op == s3stand.OpPut && !strings.HasPrefix(r.Key, "stake/selftest/") && r.Key != "stake/state" && r.Key != "stake/lease" && !strings.HasPrefix(r.Key, "stake/blobs/") {
			t.Errorf("a put of %s", r.Key)
		}
	}
}

// While one computer holds the workspace, another reads it (told so, by the
// device's name) and cannot write; a second writer waits, then is refused with
// the holder's name.
//
// spec: SPO-Xstate-INV-003, SPO-Xstate-IF-005, SPO-Xstate-OUT-001
func TestASecondWriterWaitsAndAReaderReads(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	s := a.write(t)
	mustRead(t, b, "one")
	if n := b.noted(); !strings.Contains(n, `"desk"`) || !strings.Contains(n, "read-only") {
		t.Fatalf("the reader was told %q", n)
	}
	r, err := workstate.Read(ctxT(t), b.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := publish(r, "hardware", 2, "x"); !errors.Is(err, workstate.ErrReadOnly) {
		t.Fatalf("a reader's change: %v", err)
	}
	cfg := b.config(nil)
	cfg.Wait = 2500 * time.Millisecond // longer than the lapse: the holder's renewals keep it
	if _, err := workstate.Write(ctxT(t), cfg); !errors.Is(err, workstate.ErrBusy) || !strings.Contains(err.Error(), `"desk"`) {
		t.Fatalf("the second writer: %v", err)
	}
	if err := publish(s, "hardware", 2, "two"); err != nil {
		t.Fatalf("the holder's change after it: %v", err)
	}
}

// stuck is a place whose leases claim to be held for ever: a writer whose clocks
// stopped, or whose lease is broken. Only the claim on the state stops it.
type stuck struct{ stateport.Place }

type stuckLease struct{ stateport.WriterLease }

func (stuckLease) Until() (time.Time, bool)      { return time.Time{}, true }
func (stuckLease) Lost() <-chan struct{}         { return nil }
func (stuckLease) Renew(context.Context) error   { return nil }
func (stuckLease) Release(context.Context) error { return nil }

func (p stuck) Lease(ws, device string) (stateport.WriterLease, error) {
	l, err := p.Place.Lease(ws, device)
	return stuckLease{l}, err
}

// A crashed writer's lease lapses and is taken over. The old writer, even one
// that still believes it holds the lease, cannot commit, before or after the new
// one did, and the new one's work stays.
//
// spec: SPO-Xstate-INV-002, SPO-Xstate-INV-003
func TestAWriterThatLostItsLeaseCannotCommit(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	old, err := workstate.Write(ctxT(t), a.config(stuck{a.place}))
	if err != nil {
		t.Fatal(err)
	}
	s := b.write(t) // waits out the lease and the drain
	if err := publish(old, "hardware", 2, "late"); !errors.Is(err, wsstate.ErrFenced) {
		t.Fatalf("the old writer's commit after the claim: %v", err)
	}
	if err := publish(s, "hardware", 2, "new"); err != nil {
		t.Fatal(err)
	}
	if err := publish(old, "hardware", 3, "later"); err == nil {
		t.Fatal("the old writer committed over the new one")
	}
	if err := old.Retire(context.Background()); err == nil {
		t.Fatal("the old writer retired the workspace")
	}
	mustRead(t, b, "new")
}

// A lease that is lost (here: the store answers nothing any more) ends the
// writer without a commit, and what it had uploaded is swept by the next writer.
//
// spec: SPO-Xstate-INV-002, SPO-Xstate-INV-004
func TestAnInterruptedUploadLeavesTheStateAsItWas(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	s := a.write(t)
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/blobs/", Count: 1})
	if err := publish(s, "hardware", 2, "cut"); err == nil {
		t.Fatal("an upload that was cut succeeded")
	}
	mustRead(t, b, "one")
	// the copy arrives, the pointer does not
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpPut, Key: "stake/state", Status: 403, Code: "AccessDenied", Count: 1})
	if err := publish(s, "hardware", 2, "cut"); err == nil || errors.Is(err, stateport.ErrOutcomeUnknown) {
		t.Fatalf("a refused pointer: %v", err)
	}
	if n := w.blobs(); len(n) != 2 {
		t.Fatalf("blobs %v", n)
	}
	mustRead(t, b, "one")
	s.Close(context.Background())
	first := w.computer("new")
	next := first.write(t)
	if n := w.blobs(); len(n) != 2 {
		t.Fatalf("swept before the workspace was opened and verified: %v", n)
	}
	if _, err := open(t, next); err != nil {
		t.Fatal(err)
	}
	if n := w.blobs(); len(n) != 2 || !strings.Contains(first.noted(), "1 sealed copies that its pointer does not name") {
		t.Fatalf("a computer that sees the workspace for the first time: %v, told %q", n, first.noted())
	}
	next.Close(context.Background())
	again := func() []string {
		s := b.write(t)
		if _, err := open(t, s); err != nil {
			t.Fatal(err)
		}
		s.Close(context.Background())
		return w.blobs()
	}
	if n := again(); len(n) != 2 {
		t.Fatalf("a copy of a moment ago was deleted: %v", n)
	}
	w.age(8 * 24 * time.Hour)
	if n := again(); len(n) != 1 {
		t.Fatalf("the leftover was not swept: %v", n)
	}
}

// age makes every sealed copy that is there now look as old as d.
func (w *world) age(d time.Duration) {
	names := w.blobs()
	w.srv.SetClock(func() time.Time { return time.Now().Add(-d) })
	defer w.srv.SetClock(time.Now)
	for _, n := range names {
		b, _ := w.srv.Current(bucket, "stake/"+n)
		w.srv.AdminPutVersion(bucket, "stake/"+n, b)
	}
}

// An older pointer AND the old copy it names are put back, both of the last claim,
// so nothing at the location says that they are old. Whoever writes next builds
// on the old state, but the newest copy stays there to be brought back: a
// computer that never saw the workspace deletes nothing, and one that saw an even
// older state keeps what was made under the last claim it finds.
//
// spec: SPO-Xstate-INV-009
func TestAPointerPutBackWithItsCopyCostsNoCopy(t *testing.T) {
	w := newWorld(t)
	a, old := w.computer("desk"), w.computer("cellar")
	a.install(t, 1, "one")
	mustRead(t, old, "one")
	s := a.write(t)
	if _, err := open(t, s); err != nil {
		t.Fatal(err)
	}
	if err := publish(s, "hardware", 2, "two"); err != nil {
		t.Fatal(err)
	}
	ptr, _ := w.srv.Current(bucket, "stake/state")
	copyKey := "stake/" + s.State().Blob.Name
	copy2, _ := w.srv.Current(bucket, copyKey)
	if err := publish(s, "hardware", 3, "three"); err != nil {
		t.Fatal(err)
	}
	newest := "stake/" + s.State().Blob.Name
	s.Close(context.Background())
	w.srv.AdminPutVersion(bucket, copyKey, copy2)
	w.srv.AdminPutVersion(bucket, "stake/state", ptr)
	w.age(30 * 24 * time.Hour)
	for _, c := range []*computer{w.computer("new"), old} {
		w.srv.AdminPutVersion(bucket, "stake/state", ptr)
		s := c.write(t)
		if got, err := open(t, s); err != nil || got != "two" {
			t.Fatalf("%s: %q %v", c.name, got, err)
		}
		s.Close(context.Background())
		if _, ok := w.srv.Current(bucket, newest); !ok {
			t.Fatalf("%s deleted the newest copy", c.name)
		}
	}
	// the computer that saw the newest state refuses the old one
	if _, err := a.read(t); !errors.Is(err, errRolledBack) {
		t.Fatal(err)
	}
}

// A commit whose answer is lost is looked up: it is a success when the state
// shows it, and unknown (never a failure) when nothing can be seen; the session
// then changes nothing more.
//
// spec: SPO-Xstate-INV-004, SPO-Xstate-INV-007
func TestALostAnswerIsLookedUp(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	s := a.write(t)
	for i, k := range []s3stand.FaultKind{s3stand.FaultLoseResponse, s3stand.FaultCommitThenStatus, s3stand.FaultDrop} {
		w.srv.Inject(s3stand.Fault{Kind: k, Op: s3stand.OpPut, Key: "stake/state", Status: 503, Code: "ServiceUnavailable", Count: 1})
		if err := publish(s, "hardware", uint64(2+i), fmt.Sprint("v", i)); err != nil {
			t.Fatalf("fault %d: %v", i, err)
		}
		mustRead(t, b, fmt.Sprint("v", i))
	}
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Key: "stake/state", Status: 503, Code: "ServiceUnavailable"})
	if err := publish(s, "hardware", 9, "x"); !errors.Is(err, stateport.ErrOutcomeUnknown) {
		t.Fatalf("nothing could be seen: %v", err)
	}
	w.srv.ClearFaults()
	if err := publish(s, "hardware", 10, "y"); !errors.Is(err, stateport.ErrOutcomeUnknown) {
		t.Fatalf("a change after an unknown one: %v", err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h, _, err := b.place.Peek(ctxT(t), wsID); err != nil || !h.Held {
		t.Fatalf("the lease was released although a change may still land: %+v %v", h, err)
	}
}

// A bucket that serves an old state: a computer that saw a newer one refuses it;
// a writer cannot claim it, so it overwrites nothing; a computer with no record
// opens it and is told that it could not check (the limit is stated, not hidden).
//
// spec: SPO-Xstate-SEC-001, SPO-Xstate-SEC-002
func TestAnOldStateIsRefusedWhereANewerWasSeen(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	w.srv.Snapshot()
	s := a.write(t)
	if _, err := open(t, s); err != nil {
		t.Fatal(err)
	}
	if err := publish(s, "hardware", 2, "two"); err != nil {
		t.Fatal(err)
	}
	s.Close(context.Background())
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStaleGet, Op: s3stand.OpGet, Key: "stake/state"})
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStaleGet, Op: s3stand.OpGet, Key: "stake/blobs/"})
	if _, err := a.read(t); !errors.Is(err, errRolledBack) {
		t.Fatalf("the computer that saw the newer state: %v", err)
	}
	if _, err := workstate.Write(ctxT(t), a.config(nil)); !errors.Is(err, wsstate.ErrOutdated) {
		t.Fatalf("a writer on the old state: %v", err)
	}
	// even when every answer is old: the claim is conditional
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStaleList, Op: s3stand.OpList})
	if _, err := workstate.Write(ctxT(t), a.config(nil)); !errors.Is(err, stateport.ErrSuperseded) {
		t.Fatalf("a writer on the old state and listing: %v", err)
	}
	b := w.computer("new")
	mustRead(t, b, "one")
	if !strings.Contains(b.noted(), "cannot tell whether") || !strings.Contains(b.noted(), "sequence 1") {
		t.Fatalf("the new computer was told %q", b.noted())
	}
	w.srv.ClearFaults()
	mustRead(t, a, "two")
	// --accept-rollback is the operator's word, and replaces the record
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStaleGet, Op: s3stand.OpGet})
	cfg := a.config(nil)
	cfg.AcceptRollback = true
	r, err := workstate.Read(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, r); err != nil || got != "one" || a.mem.h.Seq != 1 {
		t.Fatalf("%q %v, the record is at %d", got, err, a.mem.h.Seq)
	}
}

// The pointer and its old copy are put back for good (not only served stale), so a
// writer could claim them. It refuses before the claim, on every computer and
// every time, and the newest copy stays; a reader with a record refuses too.
// --accept-rollback goes on with the older state.
//
// spec: SPO-Xstate-SEC-001, SPO-Xstate-INV-004
func TestTheNewestCopySurvivesAPointerPutBack(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	oldPtr, _ := w.srv.Current(bucket, "stake/state")
	st, _ := wsstate.Decode(oldPtr)
	oldBlob, _ := w.srv.Current(bucket, "stake/"+st.Blob.Name)
	s := a.write(t)
	if _, err := open(t, s); err != nil {
		t.Fatal(err)
	}
	if err := publish(s, "hardware", 2, "two"); err != nil {
		t.Fatal(err)
	}
	newest := s.State().Blob.Name
	s.Close(context.Background())
	w.srv.AdminPutVersion(bucket, "stake/"+st.Blob.Name, oldBlob)
	w.srv.AdminPutVersion(bucket, "stake/state", oldPtr)
	fresh := w.computer("new")
	for _, c := range []*computer{fresh, a, fresh} {
		if _, err := workstate.Write(ctxT(t), c.config(nil)); !errors.Is(err, wsstate.ErrOutdated) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if p, _ := w.srv.Current(bucket, "stake/state"); !bytes.Equal(p, oldPtr) {
			t.Fatalf("%s changed the pointer", c.name)
		}
		if _, ok := w.srv.Current(bucket, "stake/"+newest); !ok {
			t.Fatalf("%s deleted the newest copy", c.name)
		}
	}
	if _, err := a.read(t); !errors.Is(err, errRolledBack) {
		t.Fatalf("a reader that saw the newest: %v", err)
	}
	cfg := a.config(nil)
	cfg.AcceptRollback = true
	s, err := workstate.Write(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, s); err != nil || got != "one" {
		t.Fatalf("%q %v", got, err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// What the bucket serves is checked before the store sees it: other bytes than
// the pointer names, another workspace, a pointer that is no pointer.
//
// spec: SPO-Xstate-SEC-001, SPO-Xstate-IF-001
func TestAForgedObjectIsRefused(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	mustRead(t, a, "one")
	good, _ := w.srv.Current(bucket, "stake/state")
	st, err := wsstate.Decode(good)
	if err != nil {
		t.Fatal(err)
	}
	key := "stake/" + st.Blob.Name
	body, _ := w.srv.Current(bucket, key)
	bad := bytes.Clone(body)
	bad[len(bad)-1] ^= 1
	w.srv.AdminPutVersion(bucket, key, bad)
	if _, err := a.read(t); !errors.Is(err, stateport.ErrBlobDamaged) {
		t.Fatalf("other bytes: %v", err)
	}
	w.srv.AdminPutVersion(bucket, key, body)
	other := st
	other.Workspace = strings.Repeat("cd", 16)
	enc, _ := wsstate.Encode(other)
	w.srv.AdminPutVersion(bucket, "stake/state", enc)
	if _, err := a.read(t); !errors.Is(err, wsstate.ErrForeign) {
		t.Fatalf("another workspace: %v", err)
	}
	if _, err := w.computer("new").read(t); !errors.Is(err, wsstate.ErrForeign) {
		t.Fatalf("a pointer that names another workspace than its copy: %v", err)
	}
	w.srv.AdminPutVersion(bucket, "stake/state", []byte("hello\n"))
	if _, err := a.read(t); !errors.Is(err, wsstate.ErrMalformed) {
		t.Fatalf("no pointer: %v", err)
	}
	w.srv.AdminDeleteMarker(bucket, "stake/state")
	if _, err := a.read(t); !errors.Is(err, stateport.ErrNoWorkspace) {
		t.Fatalf("nothing: %v", err)
	}
}

// A standard workspace is not sent: neither a move (before any request) nor a
// change that would make it one.
//
// spec: SPO-Xstate-PRE-001
func TestAStandardWorkspaceIsNeverSent(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	cfg := a.config(nil)
	put(t, cfg, "in.spo", sealed(wsID, "standard", 1, "one"))
	f, _ := files{}.Facts(cfg.Scratch.Path("in.spo"))
	if err := workstate.At(a.place, cfg.Scratch, cfg.IDs).Install(ctxT(t), "in.spo", f); !errors.Is(err, workstate.ErrStandardPolicy) {
		t.Fatal(err)
	}
	if n := len(w.srv.Records()); n != 0 {
		t.Fatalf("%d requests were made", n)
	}
	a.install(t, 1, "one")
	s := a.write(t)
	if err := publish(s, "standard", 2, "weak"); !errors.Is(err, workstate.ErrStandardPolicy) {
		t.Fatal(err)
	}
	if n := w.blobs(); len(n) != 1 {
		t.Fatalf("blobs %v", n)
	}
	mustRead(t, a, "one")
}

// A store that ignores the conditions of a write, or gives every object one ETag,
// is refused before anything of the workspace is sent.
//
// spec: SPO-Xstate-PRE-005
func TestAStoreWithoutConditionalWritesIsRefused(t *testing.T) {
	for name, set := range map[string]func(*s3stand.Bucket){
		"ignores conditions": func(b *s3stand.Bucket) { b.IgnoreConditional = true },
		"one ETag for all":   func(b *s3stand.Bucket) { b.ConstantETag = true },
	} {
		w := newWorld(t)
		w.srv.Do(func() { set(w.bkt) })
		a := w.computer("desk")
		cfg := a.config(nil)
		put(t, cfg, "in.spo", sealed(wsID, "hardware", 1, "one"))
		f, _ := files{}.Facts(cfg.Scratch.Path("in.spo"))
		if err := workstate.At(a.place, cfg.Scratch, cfg.IDs).Install(ctxT(t), "in.spo", f); err == nil || !strings.Contains(err.Error(), "cannot hold a workspace") {
			t.Errorf("%s: %v", name, err)
		}
		for _, r := range w.srv.Records() {
			if r.Op == s3stand.OpPut && !strings.HasPrefix(r.Key, "stake/selftest/") {
				t.Errorf("%s: a put of %s", name, r.Key)
			}
		}
	}
}

type retireFunc func() error

func (f retireFunc) Retire(context.Context, stateport.Facts) error { return f() }

// A move leaves one usable copy: the destination is taken back when the source
// cannot be retired, a workspace in use is never replaced, and the place left
// behind refuses to open. Moving back later works.
//
// spec: SPO-Xstate-INV-008, SPO-Xstate-PRE-002
func TestAMoveLeavesOneCopyInUse(t *testing.T) {
	w := newWorld(t)
	a, b := w.computer("desk"), w.computer("laptop")
	cfg := a.config(nil)
	put(t, cfg, "in.spo", sealed(wsID, "hardware", 1, "one"))
	f, _ := files{}.Facts(cfg.Scratch.Path("in.spo"))
	moved := errors.New("it changed meanwhile")
	if err := workstate.Move(ctxT(t), "in.spo", f, retireFunc(func() error { return moved }), workstate.At(a.place, cfg.Scratch, cfg.IDs)); !errors.Is(err, moved) || errors.Is(err, workstate.ErrTwoCopies) {
		t.Fatal(err)
	}
	if _, err := b.read(t); !errors.Is(err, wsstate.ErrRetired) {
		t.Fatalf("a move that was taken back: %v", err)
	}
	ok := retireFunc(func() error { return nil })
	for range 2 { // the second finds an unclaimed copy of an interrupted move
		if err := workstate.Move(ctxT(t), "in.spo", f, ok, workstate.At(a.place, cfg.Scratch, cfg.IDs)); err != nil {
			t.Fatal(err)
		}
	}
	mustRead(t, b, "one")
	s := b.write(t)
	if err := workstate.Move(ctxT(t), "in.spo", f, ok, workstate.At(a.place, cfg.Scratch, cfg.IDs)); !errors.Is(err, wsstate.ErrInUse) {
		t.Fatalf("over a workspace in use: %v", err)
	}
	if err := workstate.From(s).Retire(ctxT(t), f); err != nil {
		t.Fatal(err)
	}
	if err := publish(s, "hardware", 2, "x"); !errors.Is(err, wsstate.ErrRetired) {
		t.Fatalf("a change after the move away: %v", err)
	}
	s.Close(context.Background())
	if _, err := a.read(t); !errors.Is(err, wsstate.ErrRetired) {
		t.Fatalf("a read after the move away: %v", err)
	}
	if _, err := workstate.Write(ctxT(t), a.config(nil)); !errors.Is(err, wsstate.ErrRetired) {
		t.Fatalf("a write after the move away: %v", err)
	}
}

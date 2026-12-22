package objstate_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/backupsink"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/domain/sshsig"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/factorport"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
	"github.com/mochipool/workbench/spo/test/fakesk"
	"github.com/mochipool/workbench/spo/test/s3stand"
)

const ckKey, stateKey = "stake/checkpoint", "stake/state"

// signer is a checkpoint key.
type signer struct {
	t *testing.T
	backupsink.Signing
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pin := func(context.Context) (*ports.Secret, error) { return ports.TakeSecret([]byte("1")) }
	sk := fakesk.New(map[string]string{"d": "1"})
	p, _ := pin(context.Background())
	en, err := sk.EnrolSigner(context.Background(), factorport.SignerEnrolRequest{Device: "d", RPID: checkpoint.Application, PIN: p})
	if err != nil {
		t.Fatal(err)
	}
	return signer{t, backupsink.Signing{Source: sk, Device: "d", Clock: realClock{}, PIN: pin,
		Record: checkpoint.KeyRecord{Key: sshsig.Key{Q: en.PublicKey, Application: checkpoint.Application}, CredentialID: en.CredentialID}}}
}

func (g signer) pin() *checkpoint.LongPin {
	ws, _ := hex.DecodeString(wsID)
	return &checkpoint.LongPin{WorkspaceID: ws, KeyHash: g.Record.Hash()}
}

// of signs the state a session is at.
func (g signer) of(ws string, h stateport.Head, b wsstate.Blob) []byte {
	g.t.Helper()
	id, _ := hex.DecodeString(ws)
	sum, _ := hex.DecodeString(b.SHA256)
	sg, err := g.SignFacts(context.Background(), backupsink.Facts{WorkspaceID: id, Head: backupsink.Head(h), SlotTable: make([]byte, 32), SHA256: sum, Size: uint64(b.Size)})
	if err != nil {
		g.t.Fatal(err)
	}
	return sg.EncodeObject()
}

func (g signer) sign(s *workstate.Session) []byte {
	g.t.Helper()
	f, err := files{}.Facts(s.Path())
	if err != nil {
		g.t.Fatal(err)
	}
	return g.of(wsID, f.Head, s.State().Blob)
}

func (c *computer) session(t *testing.T, change func(*workstate.Config)) (*workstate.Session, error) {
	t.Helper()
	cfg := c.config(nil)
	if change != nil {
		change(&cfg)
	}
	s, err := workstate.Read(ctxT(t), cfg)
	if err == nil {
		t.Cleanup(func() { s.Close(context.Background()) })
	}
	return s, err
}

// checkpointed is a workspace at sequence 1, 2 and 3, signed at 2 and 3. It returns
// the pointers and the checkpoints by sequence; no sealed copy is ever lost, as in a
// bucket that keeps everything.
func checkpointed(t *testing.T, w *world, g signer) (states, cks [4][]byte) {
	t.Helper()
	a := w.computer("desk")
	a.install(t, 1, "one")
	keep := map[string][]byte{}
	save := func(i int) {
		states[i], _ = w.srv.Current(bucket, stateKey)
		cks[i], _ = w.srv.Current(bucket, ckKey)
		st, err := wsstate.Decode(states[i])
		if err != nil {
			t.Fatal(err)
		}
		keep["stake/"+st.Blob.Name], _ = w.srv.Current(bucket, "stake/"+st.Blob.Name)
	}
	save(1)
	change(t, a, 2, "two")
	r, err := a.session(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.StoreCheckpoint(ctxT(t), g.sign(r)); err != nil {
		t.Fatal(err)
	}
	save(2)
	change(t, a, 3, "three")
	if r, err = a.session(t, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.StoreCheckpoint(ctxT(t), g.sign(r)); err != nil {
		t.Fatal(err)
	}
	save(3)
	for k, b := range keep {
		if _, ok := w.srv.Current(bucket, k); !ok {
			w.srv.AdminPutVersion(bucket, k, b)
		}
	}
	return states, cks
}

func change(t *testing.T, c *computer, seq uint64, word string) {
	t.Helper()
	s := c.write(t)
	if _, err := open(t, s); err != nil {
		t.Fatal(err)
	}
	if err := publish(s, "hardware", seq, word); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// The pointer is put back behind the signed checkpoint: a computer that never saw
// the workspace refuses it to read, to write and in a turn, and so does one whose
// own record is older than both. A state that parted from the signed one is refused
// too. The newest state opens everywhere.
//
// spec: SPO-Xstate-SEC-004
func TestAStateBehindItsCheckpointIsRefusedByEverybody(t *testing.T) {
	w := newWorld(t)
	states, _ := checkpointed(t, w, newSigner(t))
	mustRead(t, w.computer("fresh"), "three")

	w.srv.AdminPutVersion(bucket, stateKey, states[1])
	old := w.computer("old") // saw sequence 1 and nothing since
	old.mem.h.Seq, old.mem.ws, old.mem.found = 1, wsID, true
	for _, c := range []*computer{w.computer("new"), old} {
		if _, err := c.read(t); !errors.Is(err, workstate.ErrBehindCheckpoint) {
			t.Fatalf("%s reads: %v", c.name, err)
		}
		if _, err := c.session(t, func(c *workstate.Config) { c.Pin = newSigner(t).pin() }); err == nil {
			t.Fatal("a pin made it better")
		}
	}
	n := w.computer("writer")
	cfg := n.config(nil)
	if _, err := workstate.Write(ctxT(t), cfg); err == nil {
		t.Fatal("a writer built on it")
	}
	if n.mem.found {
		t.Fatal("the refused state was recorded")
	}

	// a fork at a later sequence
	w.srv.AdminPutVersion(bucket, stateKey, states[3])
	st, _ := wsstate.Decode(states[3])
	forked := sealed(wsID, "hardware", 9, "fork")
	b, err := wsstate.NewBlob(wsstate.Claim{Workspace: wsID, Writer: st.Writer, Generation: st.Generation}, strings.Repeat("ef", 16), int64(len(forked)), sha(forked))
	if err != nil {
		t.Fatal(err)
	}
	w.srv.AdminPutVersion(bucket, "stake/"+b.Name, forked)
	st.Blob = b
	enc, err := wsstate.Encode(st)
	if err != nil {
		t.Fatal(err)
	}
	w.srv.AdminPutVersion(bucket, stateKey, enc)
	if _, err := w.computer("other").read(t); !errors.Is(err, workstate.ErrBehindCheckpoint) {
		t.Fatalf("a fork: %v", err)
	}
}

// A session that has the workspace open takes over no state that lacks the
// checkpoint: it keeps what it has and stores nothing.
//
// spec: SPO-Xstate-SEC-004
func TestATurnAdoptsNoStateBehindItsCheckpoint(t *testing.T) {
	w := newWorld(t)
	g := newSigner(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	// the bucket shows a change (2), and the signed checkpoint of a later one (5)
	st0, _ := w.srv.Current(bucket, stateKey)
	st, _ := wsstate.Decode(st0)
	two, five := sealed(wsID, "hardware", 2, "two"), sealed(wsID, "hardware", 5, "five")
	claim := wsstate.Claim{Workspace: wsID, Writer: st.Writer, Generation: st.Generation}
	b2, _ := wsstate.NewBlob(claim, strings.Repeat("22", 16), int64(len(two)), sha(two))
	b5, _ := wsstate.NewBlob(claim, strings.Repeat("55", 16), int64(len(five)), sha(five))
	w.srv.AdminPutVersion(bucket, "stake/"+b2.Name, two)
	mac, _ := hex.DecodeString(sha(five))
	w.srv.AdminPutVersion(bucket, ckKey, g.of(wsID, stateport.Head{Seq: 5, MAC: mac}, b5))
	st.Blob = b2
	st.Revision++
	enc, err := wsstate.Encode(st)
	if err != nil {
		t.Fatal(err)
	}
	w.srv.AdminPutVersion(bucket, stateKey, enc)
	if err := x.write(ctxT(t), "mine"); !errors.Is(err, workstate.ErrBehindCheckpoint) {
		t.Fatalf("a turn on it: %v", err)
	}
	if got, _ := x.read(); got != "one" {
		t.Fatalf("the session took it over: %q", got)
	}
}

// After a batch that failed, a state behind its checkpoint settles nothing: only a
// state that passes the comparison is taken over, and only that ends the wait.
//
// spec: SPO-Xstate-INV-011, SPO-Xstate-INV-013
func TestAFailedBatchIsNotSettledByAStateBehindItsCheckpoint(t *testing.T) {
	w := newWorld(t)
	g := newSigner(t)
	a := w.computer("desk")
	a.install(t, 1, "one")
	x := a.share(t, fastTurns())
	st0, _ := w.srv.Current(bucket, stateKey)
	st, _ := wsstate.Decode(st0)
	put := func(body []byte, seq uint64) {
		t.Helper()
		mac, _ := hex.DecodeString(sha(body))
		w.srv.AdminPutVersion(bucket, ckKey, g.of(wsID, stateport.Head{Seq: seq, MAC: mac}, st.Blob))
	}
	put(sealed(wsID, "hardware", 5, "five"), 5)
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultDrop, Op: s3stand.OpPut, Key: "stake/blobs/"})
	if err := x.write(ctxT(t), "lost"); err == nil {
		t.Fatal("a write succeeded that was not stored")
	}
	w.srv.ClearFaults()
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if err := x.turns.Settled(ctxT(t)); !errors.Is(err, workstate.ErrStale) {
			t.Fatalf("settled on a state behind its checkpoint: %v", err)
		}
	}
	put(sealed(wsID, "hardware", 1, "one"), 1)
	eventually(t, "the state is current", func() bool { return x.turns.Settled(ctxT(t)) == nil })
	if got, err := x.read(); err != nil || got != "one" {
		t.Errorf("%q %v", got, err)
	}
}

// What a computer that never saw the workspace learns with a pin: the checkpoint is
// there, is signed by that key and is not older than asked. Any other is refused.
//
// spec: SPO-Xstate-SEC-005
func TestAPinNeedsACheckpointOfItsKey(t *testing.T) {
	w := newWorld(t)
	g := newSigner(t)
	states, cks := checkpointed(t, w, g)
	try := func(p checkpoint.LongPin) error {
		_, err := w.computer("new").session(t, func(c *workstate.Config) { c.Pin = &p })
		return err
	}
	if err := try(g.pin().WithMin(3)); err != nil {
		t.Fatal(err)
	}
	if err := try(g.pin().WithMin(4)); !errors.Is(err, workstate.ErrPin) {
		t.Fatalf("a later one was asked for: %v", err)
	}
	if err := try(*newSigner(t).pin()); !errors.Is(err, workstate.ErrPin) {
		t.Fatalf("another key: %v", err)
	}
	other := *g.pin()
	other.WorkspaceID = make([]byte, 16)
	if err := try(other); !errors.Is(err, workstate.ErrPin) {
		t.Fatalf("another workspace: %v", err)
	}
	// both put back: what is there is genuine and old, and only the minimum shows it
	w.srv.AdminPutVersion(bucket, stateKey, states[2])
	w.srv.AdminPutVersion(bucket, ckKey, cks[2])
	if err := try(*g.pin()); err != nil {
		t.Fatalf("the limit of a pin without a minimum: %v", err)
	}
	if err := try(g.pin().WithMin(3)); !errors.Is(err, workstate.ErrPin) {
		t.Fatalf("both put back: %v", err)
	}
	w.srv.AdminDeleteMarker(bucket, ckKey)
	if err := try(*g.pin()); !errors.Is(err, workstate.ErrPin) {
		t.Fatalf("no checkpoint: %v", err)
	}
	if _, err := w.computer("no pin").session(t, nil); err != nil {
		t.Fatalf("without a pin none is needed: %v", err)
	}
}

// A known head is checked whatever the computer remembers itself, and so is the
// record when the known head is newer.
//
// spec: SPO-Xstate-SEC-006
func TestAKnownHeadIsCheckedBesideTheRecord(t *testing.T) {
	w := newWorld(t)
	a := w.computer("desk")
	a.install(t, 5, "five")
	mustRead(t, a, "five")
	mac := make([]byte, 32)
	for _, seq := range []uint64{5, 9} { // at the record's sequence with another MAC, and later
		if _, err := a.session(t, func(c *workstate.Config) { c.Known = &stateport.Head{Seq: seq, MAC: mac} }); !errors.Is(err, workstate.ErrNotContained) {
			t.Fatalf("sequence %d: %v", seq, err)
		}
	}
	a.mem.h.Seq = 7
	s, err := a.session(t, func(c *workstate.Config) { c.Known = &stateport.Head{Seq: 4, MAC: mac} })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, s); !errors.Is(err, errRolledBack) {
		t.Fatalf("the record counts beside --head: %v", err)
	}
}

// Of two computers that sign at the same time one stores; the other finds out and
// replaces nothing. A lost answer is looked up. What is not a checkpoint of the
// state that is there is not sent.
//
// spec: SPO-Xstate-INV-013
func TestACheckpointReplacesOnlyTheOneItWasComparedWith(t *testing.T) {
	w := newWorld(t)
	g := newSigner(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	sa, err := a.session(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	change(t, b, 2, "two")
	sb, err := b.session(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sb.StoreCheckpoint(ctxT(t), g.sign(sa)); err == nil {
		t.Fatal("a checkpoint of another copy was stored")
	}
	w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultLoseResponse, Op: s3stand.OpPut, Key: ckKey, Count: 1})
	if err := sb.StoreCheckpoint(ctxT(t), g.sign(sb)); err != nil {
		t.Fatal(err)
	}
	want, _ := w.srv.Current(bucket, ckKey)
	if err := sa.StoreCheckpoint(ctxT(t), g.sign(sa)); !errors.Is(err, stateport.ErrSuperseded) {
		t.Fatalf("the older one: %v", err)
	}
	if got, _ := w.srv.Current(bucket, ckKey); string(got) != string(want) {
		t.Fatal("the newer checkpoint was replaced")
	}
}

// moving is a place where another computer stores and signs a change between the
// read of the pointer and that of the checkpoint.
type moving struct {
	stateport.Place
	between func()
}

func (m *moving) LoadCheckpoint(ctx context.Context) ([]byte, stateport.Token, error) {
	if f := m.between; f != nil {
		m.between = nil
		f()
	}
	return m.Place.LoadCheckpoint(ctx)
}

// No false alarm: a checkpoint newer than the pointer that was read a moment before
// makes the reader look again.
//
// spec: SPO-Xstate-SEC-004
func TestACheckpointStoredMeanwhileIsNoAlarm(t *testing.T) {
	w := newWorld(t)
	g := newSigner(t)
	a, b := w.computer("desk"), w.computer("laptop")
	a.install(t, 1, "one")
	pl := &moving{Place: b.place, between: func() {
		change(t, a, 2, "two")
		s, err := a.session(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StoreCheckpoint(ctxT(t), g.sign(s)); err != nil {
			t.Fatal(err)
		}
	}}
	s, err := workstate.Read(ctxT(t), b.config(pl))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, s); err != nil || got != "two" {
		t.Fatalf("%q %v", got, err)
	}
}

// What is there and is no checkpoint of the workspace is refused, not passed over;
// a location that does not answer for it likewise. --accept-rollback overrules it,
// and removes it only after the state opened.
//
// spec: SPO-Xstate-SEC-004, SPO-Xstate-SEC-007
func TestADamagedCheckpointIsRefusedAndAcceptRemovesIt(t *testing.T) {
	w := newWorld(t)
	g := newSigner(t)
	states, cks := checkpointed(t, w, g)
	st, _ := wsstate.Decode(states[3])
	flipped := append([]byte(nil), cks[3]...)
	flipped[len(flipped)/4] ^= 1
	unsigned := append([]byte(nil), cks[3]...)
	copy(unsigned, strings.Replace(string(cks[3]), "sequence 3", "sequence 9", 1))
	for name, obj := range map[string][]byte{"empty": {}, "text": []byte("hello\n"), "flipped": flipped, "changed after signing": unsigned,
		"of another workspace": g.of(strings.Repeat("cd", 16), stateport.Head{Seq: 3, MAC: make([]byte, 32)}, st.Blob)} {
		w.srv.AdminPutVersion(bucket, ckKey, obj)
		if _, err := w.computer("c").read(t); !errors.Is(err, workstate.ErrCheckpointDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	w.srv.AdminPutVersion(bucket, ckKey, cks[3])
	f := w.srv.Inject(s3stand.Fault{Kind: s3stand.FaultStatus, Op: s3stand.OpGet, Key: ckKey, Status: 503, Code: "SlowDown"})
	if _, err := w.computer("c").read(t); err == nil {
		t.Error("a checkpoint that could not be read was passed over")
	}
	if w.srv.Fired(f) == 0 {
		t.Fatal("the fault did not fire")
	}
	w.srv.ClearFaults()

	w.srv.AdminPutVersion(bucket, stateKey, states[1])
	c := w.computer("desk")
	s, err := c.session(t, func(c *workstate.Config) { c.AcceptRollback = true })
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := w.srv.Current(bucket, ckKey); !ok {
		t.Fatal("removed before the state was unlocked")
	}
	if _, err := open(t, s); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.srv.Current(bucket, ckKey); ok || !strings.Contains(c.noted(), "it was removed") {
		t.Fatalf("still there: %v\n%s", ok, c.noted())
	}
	mustRead(t, w.computer("next"), "one")
}

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

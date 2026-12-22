// Package workstate runs a command on a workspace whose sealed state is kept
// somewhere else than on this computer (ADR 0016 decision 6). It fetches the
// current sealed copy into a private working directory, lets the sealed store
// work on it, and makes every commit the workspace's state before the store
// reports success. It knows the place only as stateport.Place: not what it is,
// nor where.
//
// A reader takes no lease and can change nothing. A writer holds the lease,
// claims the state before it fetches the copy it builds on, and changes the
// state only while the state still carries that claim; so a writer that lost its
// lease, however long it slept, cannot commit (domain/wsstate).
//
// A process that stays open for hours would keep every other writer out. It
// works in turns instead (Turns): it is the writer only while it has something to
// write, and what keeps two such processes apart is a lease of its own
// (SessionPlace).
package workstate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/leaseport"
	"github.com/mochipool/workbench/spo/internal/ports/scratchport"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// WorkingFile is the name of the working copy in the scratch space.
const WorkingFile = "workspace.spo"

// DefaultWait is how long a writer waits for the lease: longer than a crashed
// holder's lease takes to lapse and drain (55 s at the lease's defaults).
const DefaultWait = 2 * time.Minute

// requestMax bounds one change of the pointer.
const requestMax = 10 * time.Second

// sweepAfter is how old a copy the state does not name must be before a writer
// deletes it.
const sweepAfter = 7 * 24 * time.Hour

// changeTries is how often one change is sent while its outcome is not known.
const changeTries = 3

var (
	// ErrBusy: another writer holds the workspace.
	ErrBusy = errors.New("the workspace is in use by another writer")
	// ErrReadOnly: a reader tried to change the workspace.
	ErrReadOnly = errors.New("the workspace was opened read-only")
	// ErrStandardPolicy: a workspace a bucket holder could guess the passphrase of.
	ErrStandardPolicy = errors.New("a workspace under the standard policy is kept on this computer only: whoever can read the location could guess its passphrase offline. Rotate it to an authenticator first: spo workspace rotate --policy hardware")
	// ErrMemory: this computer's record of the workspace cannot be used.
	ErrMemory = errors.New("this computer's record of the newest state it saw cannot be used")
)

// Config is one workspace at one place, on this computer.
type Config struct {
	Place   stateport.Place
	Files   stateport.SealedFiles
	Memory  stateport.HeadMemory
	Scratch scratchport.Scratch // a private directory of this process
	Clock   leaseport.Clock
	Timers  ports.Timers   // every wait and every age of this process
	IDs     ports.IDSource // the ids in the names of the sealed copies
	Device  string
	Wait    time.Duration // DefaultWait when zero
	// AcceptRollback is the operator's word that an older state is intended.
	AcceptRollback bool
	// Known is a head the operator recorded elsewhere: the state must contain it,
	// whatever this computer's own record says. Pin names the key of the signed
	// checkpoint the place must have. Both are nil for a computer that is set up.
	Known *stateport.Head
	Pin   *checkpoint.LongPin
	// Note tells the operator something that is not an error.
	Note func(string)
}

// Session is a working copy and, for a writer, the authority to change the
// state it was made from.
type Session struct {
	c      Config
	writer bool

	lease stateport.WriterLease
	stop  context.CancelFunc
	done  chan struct{}

	file    string // the working copy in the scratch space
	known   bool   // this computer had a record of the workspace before this session
	loaded  uint64 // the generation of the last claim before this session's own
	untried bool   // the place's conditional writes are not tried at this claim

	mu      sync.Mutex
	state   wsstate.State
	token   stateport.Token
	claim   wsstate.Claim
	swept   bool
	unknown bool // a change was sent whose outcome is not known
	copies  int

	ck        *Checkpoint // the checkpoint the state was compared with
	ckToken   stateport.Token
	ckRefused bool // the operator overruled the one that is there
}

func (c *Config) defaults() {
	if c.Wait == 0 {
		c.Wait = DefaultWait
	}
	if c.Note == nil {
		c.Note = func(string) {}
	}
}

// Read fetches the current state for a command that changes nothing. It takes
// no lease; when a writer holds one, the operator is told whose state this is.
func Read(ctx context.Context, c Config) (*Session, error) {
	c.defaults()
	s := &Session{c: c, file: WorkingFile}
	st, tok, err := c.Place.Load(ctx)
	if err != nil {
		return nil, err
	}
	for try := 0; ; try++ {
		if s.state, s.token = st, tok; st.Status != wsstate.Live {
			return nil, wsstate.ErrRetired
		}
		err := s.fetch(ctx)
		if err == nil {
			break
		}
		if !errors.Is(err, stateport.ErrBlobGone) || try == changeTries {
			return nil, err
		}
		// a writer replaced the copy between the two reads
		if st, tok, err = c.Place.Load(ctx); err != nil {
			return nil, err
		}
	}
	if h, found, err := c.Place.Peek(ctx, st.Workspace); err == nil && found && h.Held {
		c.Note(fmt.Sprintf("the workspace is being changed from %s right now; it is opened read-only here, at the last change that was stored", Who(h)))
	}
	return s, nil
}

// Who names the writer for the operator.
func Who(h stateport.Occupant) string {
	id := h.ID
	if len(id) > 8 {
		id = id[:8]
	}
	if h.Device == "" {
		return "another computer or session (id " + id + ", which gave no device name)"
	}
	return "\"" + h.Device + "\" (id " + id + ")"
}

const lapse = "a computer that crashed or lost its connection is passed over about a minute after its last sign of life"

const howLong = "a session or a service has it for seconds at a time, a command until it ends; " + lapse

// busy is ErrBusy with who has the workspace.
func busy(ctx context.Context, c Config, ws string, err error) error {
	holder := "nobody could be named"
	if h, found, perr := c.Place.Peek(ctx, ws); perr == nil && found && h.Held {
		holder = "it is " + Who(h)
	}
	return fmt.Errorf("%w: %s, and it was still in use after %s; nothing was opened or changed. Commands that only read work meanwhile; %s (%w)", ErrBusy, holder, c.Wait, howLong, err)
}

// Write takes the lease and the state, and fetches the copy to build on.
func Write(ctx context.Context, c Config) (_ *Session, err error) {
	c.defaults()
	st, _, err := c.Place.Load(ctx)
	if err != nil {
		return nil, err
	}
	if st.Status != wsstate.Live {
		return nil, wsstate.ErrRetired
	}
	ws := st.Workspace
	l, err := c.Place.Lease(ws, c.Device)
	if err != nil {
		return nil, err
	}
	if h, found, perr := c.Place.Peek(ctx, ws); perr == nil && found && h.Held {
		c.Note(fmt.Sprintf("the workspace is in use from %s; waiting up to %s for it (%s)", Who(h), c.Wait, howLong))
	}
	actx, cancel := context.WithTimeout(ctx, c.Wait)
	err = l.Acquire(actx)
	cancel()
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return nil, busy(ctx, c, ws, err)
		}
		return nil, err
	}
	s := &Session{c: c, writer: true, lease: l, file: WorkingFile}
	s.keep()
	defer func() {
		if err != nil {
			s.Close(context.WithoutCancel(ctx))
		}
	}()
	if err := s.take(ctx, ws); err != nil {
		return nil, err
	}
	if err := s.fetch(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// take claims the state. A change of an earlier writer that lands between the
// read and the claim is seen by the next try, so it is built on, not lost.
func (s *Session) take(ctx context.Context, ws string) error {
	id, gen := s.lease.Writer()
	for try := 0; ; try++ {
		st, tok, err := s.c.Place.Load(ctx)
		if err != nil {
			return err
		}
		if st.Workspace != ws {
			return wsstate.ErrForeign
		}
		if !s.c.AcceptRollback {
			// before the claim, which would hide it from the next writer
			copies, err := s.c.Place.Names(ctx)
			if err != nil {
				return fmt.Errorf("the sealed copies cannot be listed: %w", err)
			}
			names := make([]string, len(copies))
			for i, c := range copies {
				names[i] = c.Name
			}
			if st.Outdated(names) {
				return fmt.Errorf("%w. Nothing was changed, and no copy was deleted. Run the command again; if it stays so, bring the newest state back (a versioned bucket can restore the object `state`); only if the older state is the one you want, run the command once with --accept-rollback, which also gives the newer copies up", wsstate.ErrOutdated)
			}
		}
		next, claim, err := st.Claim(id, gen)
		if err != nil {
			return err
		}
		s.state, s.token, s.claim, s.loaded = st, tok, claim, st.Generation
		err = s.change(ctx, next)
		if err == nil {
			if err := s.state.Holds(claim); err != nil || s.untried {
				return err
			}
			// the place was tried when the workspace came to it; that it still keeps two
			// writers apart is tried at every claim
			if err := s.c.Place.Refuses(ctx, next, tok); errors.Is(err, stateport.ErrUnconditional) {
				return err
			}
			return nil
		}
		if !errors.Is(err, stateport.ErrSuperseded) || try == changeTries {
			return fmt.Errorf("the workspace could not be claimed: %w", err)
		}
	}
}

// change replaces the state this session knows with next, conditional on it,
// within the lease. nil means it was made. ErrSuperseded: it was not and never
// will be. ErrOutcomeUnknown: nobody knows. Any other error: it was not made.
func (s *Session) change(ctx context.Context, next wsstate.State) error {
	unknown := false
	for try := 0; try < changeTries; try++ {
		rctx, cancel, err := leaseport.RequestContext(ctx, s.lease, s.c.Clock.Now(), requestMax)
		if err != nil {
			if unknown {
				break
			}
			return err
		}
		tok, err := s.c.Place.Replace(rctx, next, s.token)
		cancel()
		if err == nil {
			s.state, s.token = next, tok
			return nil
		}
		if !unknown && !errors.Is(err, stateport.ErrOutcomeUnknown) {
			return err // a definite answer to the only copy sent
		}
		unknown = true
		// Once a copy may have landed only the state itself can tell. Looking needs
		// no lease: it changes nothing.
		seen, tok, err := s.c.Place.Load(ctx)
		if err != nil {
			continue
		}
		switch wsstate.Settle(s.state, next, seen) {
		case wsstate.Landed:
			// seen may be a later writer's claim on it: this session then holds
			// nothing any more, which the next change finds out from the state
			s.state, s.token = seen, tok
			return nil
		case wsstate.NeverLands:
			return stateport.ErrSuperseded
		case wsstate.Unsettled:
			s.unknown = true
			return stateport.ErrOutcomeUnknown
		}
	}
	s.unknown = true
	return stateport.ErrOutcomeUnknown
}

// fetch makes the working copy from the copy the state names and seeds the head
// it must contain.
func (s *Session) fetch(ctx context.Context) error {
	ws, head, found, err := s.c.Memory.Load()
	if s.c.AcceptRollback {
		found = false
	} else if err != nil {
		return fmt.Errorf("%w: %w. It is what shows that a state is not an older one; --accept-rollback replaces it by the state that is there", ErrMemory, err)
	} else if found && ws != "" && ws != s.state.Workspace {
		return fmt.Errorf("%w: this computer knows this location as another workspace", wsstate.ErrForeign)
	}
	s.known = found
	if err := s.c.Scratch.Remove(s.file); err != nil && !notThere(s.c.Scratch, s.file) {
		return err
	}
	f, err := s.c.Scratch.Open(s.file)
	if err != nil {
		return err
	}
	err = s.c.Place.Fetch(ctx, s.state.Blob, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	path := s.Path()
	facts, err := s.c.Files.Facts(path)
	if err != nil {
		return fmt.Errorf("the copy at the location is not a sealed workspace: %w", err)
	}
	if facts.Workspace != s.state.Workspace {
		return fmt.Errorf("%w: the sealed copy is of another workspace than its pointer says", wsstate.ErrForeign)
	}
	if err := s.compare(ctx, path); err != nil {
		return err
	}
	if !found {
		if !s.c.AcceptRollback && s.c.Known == nil && s.c.Pin == nil {
			signed := "There is no signed checkpoint beside it"
			if s.ck != nil {
				signed = fmt.Sprintf("It contains the signed checkpoint beside it (sequence %d, key %x), but nothing here says whose key that is", s.ck.Seq, s.ck.KeyHash)
			}
			s.c.Note(fmt.Sprintf("this computer has no record of this workspace, so it cannot tell whether the location gave it an older state. The state is at sequence %d (compare it with the head another computer shows: spo store verify); it is recorded once it opens. %s", facts.Head.Seq, signed))
		}
		return nil
	}
	return s.c.Files.SeedHead(path, s.state.Workspace, head)
}

func notThere(sc scratchport.Scratch, name string) bool {
	es, err := sc.Entries()
	if err != nil {
		return false
	}
	for _, e := range es {
		if e.Name == name {
			return false
		}
	}
	return true
}

// Path is the working copy.
func (s *Session) Path() string { return s.c.Scratch.Path(s.file) }

// Writable reports whether this session may change the workspace.
func (s *Session) Writable() bool { return s.writer }

// State is the state as this session last saw or made it.
func (s *Session) State() wsstate.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Opened records the head of the working copy once it has been unlocked and
// verified; never before, or a forged copy could make this computer refuse the
// true one.
//
// Only then does a writer remove leftovers: before, the state could still turn out
// to be an older one, and a copy it does not name the newest.
func (s *Session) Opened(ctx context.Context, h stateport.Head) error {
	if s.c.AcceptRollback {
		if err := s.c.Memory.Replace(s.State().Workspace, h); err != nil {
			return err
		}
		s.dropRefused(ctx)
		return nil
	}
	if err := s.c.Memory.Advance(s.State().Workspace, h); err != nil {
		return err
	}
	if s.writer && !s.swept {
		s.swept = true
		s.sweep(ctx)
	}
	return nil
}

// Publish makes the working copy, which ends at head, the workspace's state.
// copyTo writes a consistent sealed copy of it. Nil is the only success.
// ErrOutcomeUnknown means nobody knows; after any other error the change is not
// part of the workspace and never will be.
func (s *Session) Publish(ctx context.Context, head stateport.Head, copyTo func(ctx context.Context, dest string) error) error {
	if !s.writer {
		return ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unknown {
		return stateport.ErrOutcomeUnknown
	}
	if err := s.state.Holds(s.claim); err != nil {
		return err
	}
	s.copies++
	name := fmt.Sprintf("out-%d.spo", s.copies)
	defer s.c.Scratch.Remove(name)
	path := s.c.Scratch.Path(name)
	if err := copyTo(ctx, path); err != nil {
		return err
	}
	facts, err := s.c.Files.Facts(path)
	if err != nil {
		return err
	}
	if facts.Workspace != s.claim.Workspace || facts.Head.Seq != head.Seq || !bytes.Equal(facts.Head.MAC, head.MAC) {
		return errors.New("the sealed copy is not the state to store")
	}
	// the lease ends the upload too: a copy nobody may commit is not worth sending
	uctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-s.lease.Lost():
			cancel(leaseport.ErrAuthorityLost)
		case <-uctx.Done():
		}
	}()
	b, err := store(uctx, s.c.Place, s.c.Scratch, s.c.IDs, name, facts, s.claim)
	if err != nil {
		if cause := context.Cause(uctx); errors.Is(cause, leaseport.ErrAuthorityLost) {
			err = cause
		}
		return err
	}
	old := s.state.Blob
	next, err := s.state.Commit(s.claim, b)
	if err != nil {
		return err
	}
	if err := s.change(ctx, next); err != nil {
		if errors.Is(err, stateport.ErrSuperseded) {
			return fmt.Errorf("%w: %w", wsstate.ErrFenced, err)
		}
		return err
	}
	if err := s.c.Memory.Advance(s.claim.Workspace, head); err != nil {
		s.c.Note("the change is stored, but this computer could not record it: until it can, it would not notice this state being replaced by the one before (" + err.Error() + ")")
	}
	if old.Name != b.Name && s.state.Holds(s.claim) == nil {
		_ = s.c.Place.Remove(ctx, old.Name) // what stays is swept at the next claim
	}
	return nil
}

// store sends the sealed file name of the scratch space as a new copy. This and
// nothing else sends bytes of a workspace, and it sends only what Facts
// recognised as a sealed workspace that a location may hold.
func store(ctx context.Context, p stateport.Blobs, sc scratchport.Scratch, ids ports.IDSource, name string, facts stateport.Facts, c wsstate.Claim) (wsstate.Blob, error) {
	if facts.Policy != "hardware" && facts.Policy != "strict" {
		return wsstate.Blob{}, ErrStandardPolicy
	}
	f, err := sc.Open(name)
	if err != nil {
		return wsstate.Blob{}, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return wsstate.Blob{}, err
	}
	id, err := ids.NewID()
	if err != nil {
		return wsstate.Blob{}, err
	}
	b, err := wsstate.NewBlob(c, hex.EncodeToString(id[:]), n, hex.EncodeToString(h.Sum(nil)))
	if err != nil {
		return wsstate.Blob{}, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return wsstate.Blob{}, err
	}
	return b, p.Put(ctx, b, f)
}

// sweep removes the leftovers of crashed and fenced writers. It runs after the
// claim, when no writer can still make one of them current. That a copy is not
// named does not show that it is a leftover: a pointer that was put back does not
// name the newest copy either. So a copy is deleted only
//
//   - on a computer that had seen this workspace before, and so refuses a state
//     that does not contain what it saw;
//   - when it was made under an earlier claim than the last one the state carried:
//     a commit of that last claim may be the newer one the pointer was put back from;
//   - when it is older than sweepAfter, the time to notice and to bring it back.
//
// spec: SPO-Xstate-INV-009
func (s *Session) sweep(ctx context.Context) {
	copies, err := s.c.Place.Names(ctx)
	if err != nil {
		return
	}
	current, now, others := s.State().Blob.Name, s.c.Clock.Now(), 0
	for _, c := range copies {
		if c.Name == current || ctx.Err() != nil {
			continue
		}
		others++
		gen, ok := wsstate.BlobGeneration(c.Name)
		if s.known && ok && gen < s.loaded && !c.At.IsZero() && now.Sub(c.At) > sweepAfter {
			_ = s.c.Place.Remove(ctx, c.Name)
		}
	}
	if others > 0 && !s.known {
		s.c.Note(fmt.Sprintf("the location also holds %d sealed copies that its pointer does not name. An interrupted command leaves such copies; so does a pointer that somebody put back to an older state. This computer sees the workspace for the first time and deletes none of them: compare the sequence above with another computer", others))
	}
}

// Retire ends the workspace at this place after it was copied elsewhere.
func (s *Session) Retire(ctx context.Context) error {
	if !s.writer {
		return ErrReadOnly
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := s.state.Retire(s.claim)
	if err != nil {
		return err
	}
	return s.change(ctx, next)
}

// keep renews the lease until the session closes or the lease is lost.
func (s *Session) keep() { s.stop, s.done = renew(s.c.Timers, s.lease) }

func renew(timers ports.Timers, l leaseport.Lease) (stop context.CancelFunc, done chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan struct{})
	every := leaseport.TermOf(l) / 4
	if every <= 0 {
		every = 5 * time.Second
	}
	go func() {
		defer close(done)
		t := timers.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-l.Lost():
				return
			case <-t.C():
				if err := l.Renew(ctx); errors.Is(err, leaseport.ErrAuthorityLost) {
					return
				}
			}
		}
	}()
	return cancel, done
}

// Close gives the lease up. The caller removes the scratch space. A session
// with a change of unknown outcome lets its lease lapse instead, so that the
// next writer waits until a late request can no longer land.
func (s *Session) Close(ctx context.Context) error {
	if !s.writer || s.stop == nil {
		return nil
	}
	s.stop()
	<-s.done
	s.stop = nil
	if s.unknown {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, requestMax)
	defer cancel()
	if err := s.lease.Release(rctx); err != nil {
		return fmt.Errorf("the workspace could not be released; other computers wait about a minute for it: %w", err)
	}
	return nil
}

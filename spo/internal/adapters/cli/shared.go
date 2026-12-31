package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Shared is the one open workspace of a program that runs several commands, one
// tree after another, over the same workspace: the terminal UI. It is nil on the
// command line, where a process runs one command.
//
// The rule: ONE PROCESS, ONE OPEN HANDLE. A command that runs by itself opens the
// workspace, works and closes it, and nothing else opens it meanwhile. While a
// session holds it open, a command is lent the session's handle instead of
// opening a second one, and one command has it at a time. The store
// serialises the transactions of the two, as it does for two processes, so
// neither sees half of what the other writes; views are read in short read
// transactions of their own. A session that ends closes its link first, waits for the
// command that has the handle, and closes the workspace last.
//
// spec: SPO-Xmail-INV-010
type Shared struct {
	mu      sync.Mutex
	changed chan struct{} // closed and replaced at every change
	busy    string        // the command that may open the workspace itself, "" for none
	live    *liveDesk
	ending  bool // live takes no new user
	lent    bool // a command has live's handle
	readers int  // views being read from it
	handles map[party.Fingerprint]seenHandle
	step    bool   // the command that starts now is a step of a workflow
	given   bool   // the credential was given for that workflow
	lends   uint64 // how often a command was given live's handle back: it may have written
}

// lendCount is how often a command has given back the handle of the session.
func (s *Shared) lendCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lends
}

// liveDesk is the workspace a session holds open.
type liveDesk struct {
	r    *partyRun
	link peerport.Link // nil when the peer link is not run here
	self string
	// readOnly: the handle was opened to look (a workspace kept elsewhere).
	readOnly bool
	// flags are the session's own view of the chain, as the review and the approval of
	// a request take them.
	flags []string
	// glanceKept is what the glance of the overview read (status.go).
	glanceMu   sync.Mutex
	glanceKept glanceCache
	// what the last view knows of the requests, for the activities (activity.go)
	reqMu  sync.Mutex
	theirs map[party.MessageID]party.Fingerprint // requests that wait here, and who asked
	ours   map[party.MessageID]party.Fingerprint // requests that went out, and to whom
}

// file is the working file of the open workspace. It changes when the state of a
// shared workspace is taken over from another writer.
func (l *liveDesk) file() string { return l.r.a.workspaceFile() }

// seenHandle is what an explicit lookup found at an address.
type seenHandle struct{ address, text string }

// NewShared is the shared workspace of one program run.
func NewShared() *Shared {
	return &Shared{changed: make(chan struct{}), handles: map[party.Fingerprint]seenHandle{}}
}

// signal wakes whoever waits. Called with mu held.
func (s *Shared) signal() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// notBesideSession are the commands that replace the workspace file, its keys or
// its place, or that run a link of their own. They need the workspace for
// themselves, so they are refused while a session holds it.
var notBesideSession = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range []string{
		"init", "session", "desk", "serve", "party serve", "party connect", "party rotate",
		"store attach", "store checkpoint", "store move", "store verify", "store restore", "store convert", "store recover",
		"store passphrase change", "store recovery-key new",
		"workspace migrate", "workspace rotate", "workspace policy set",
		"workspace slot add-backend", "workspace slot add-fido2", "workspace slot remove",
		"workspace checkpoint-key enroll", "workspace checkpoint-key remove",
	} {
		m[p] = true
	}
	return m
}()

// quietBesideSession are the commands that ask for no passphrase to use the
// workspace the operator opened for the session: they read and answer mail and
// show what waits. An approval is among them because it asks for the passphrase
// itself, after its review, before it signs. Every other command asks as it does
// alone.
var quietBesideSession = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range []string{
		"inbox", "inbox list", "inbox read", "inbox delete", "outbox", "outbox list", "outbox retry", "message",
		"party list", "party show", "party events", "party requests", "party review", "party approve", "party refuse",
		"party rotation list",
	} {
		m[p] = true
	}
	return m
}()

// opensItself are the commands of the class StateNone that open a workspace
// all the same.
var opensItself = map[string]bool{"store attach": true, "store move": true}

func errBeside(path string) error {
	return fmt.Errorf("%q needs the workspace for itself and a session holds it open: stop the session first, then run it again. Nothing was asked or changed", path)
}

// enter gives a command its turn: the right to open the workspace, or the open one
// of the session (loan). It waits for whoever has the turn. release gives it back.
//
// spec: SPO-Xmail-INV-010, SPO-Xmail-INV-011
func (s *Shared) enter(ctx context.Context, path, class string, note func(string)) (loan *liveDesk, release func(), err error) {
	told := false
	for {
		s.mu.Lock()
		switch {
		case s.live != nil && !s.ending && notBesideSession[path], s.live == nil && s.busy == "session" && notBesideSession[path]:
			s.mu.Unlock()
			return nil, nil, errBeside(path)
		case s.live != nil && !s.ending && !s.lent:
			l := s.live
			if l.readOnly && class != StateReads {
				s.mu.Unlock()
				return nil, nil, fmt.Errorf("%q changes the workspace, and it is open here only to look at: close the lists first. Nothing was asked or changed", path)
			}
			s.lent = true
			s.signal()
			s.mu.Unlock()
			return l, func() {
				if cf, ok := l.r.s.Sealed.(ColdFactors); ok {
					cf.SetColdSource(noCold)
				}
				s.mu.Lock()
				s.lent = false
				s.lends++
				s.signal()
				s.mu.Unlock()
			}, nil
		case s.live == nil && s.busy == "":
			s.mu.Unlock()
			if release, ok := s.tryTurn(path); ok {
				return nil, release, nil
			}
			continue
		}
		who, wait := s.busy, s.changed
		s.mu.Unlock()
		if !told && note != nil {
			told = true
			note(fmt.Sprintf("waiting for %q, which has the workspace open", who))
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
}

// tryTurn takes the right to open the workspace if nobody has it now.
func (s *Shared) tryTurn(who string) (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live != nil || s.busy != "" {
		return nil, false
	}
	s.busy = who
	s.signal()
	return func() {
		s.mu.Lock()
		s.busy = ""
		s.signal()
		s.mu.Unlock()
	}, true
}

// noCold is the cold-key source while no command has the handle: the session itself
// never reads a cold key.
var noCold = ColdOpen{Passphrase: func(context.Context, bool) (*secret.Buffer, error) {
	return nil, errors.New("no command asked for the cold key")
}}

// publish makes the workspace of a session the open one. retire takes it back: it
// returns when no command and no view uses it, and the caller then closes it.
func (s *Shared) publish(l *liveDesk) (retire func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live, s.ending = l, false
	s.given = s.step // the credential was asked just now, to open it for a workflow
	s.signal()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.live != l {
			return
		}
		s.ending = true
		s.signal()
		for s.lent || s.readers > 0 {
			wait := s.changed
			s.mu.Unlock()
			<-wait
			s.mu.Lock()
		}
		s.live, s.ending, s.given = nil, false, false
		s.signal()
	}
}

// Step implements uidesk.Keeper.
func (s *Shared) Step(on bool) { s.mu.Lock(); s.step = on; s.mu.Unlock() }

// Forget implements uidesk.Keeper.
func (s *Shared) Forget() { s.mu.Lock(); s.step, s.given = false, false; s.mu.Unlock() }

// vouched reports that the operator gave the passphrase for the workflow whose step
// runs now. A workspace that opens with authenticators is never vouched for: each
// command asks for the touch.
//
// spec: SPO-Xmail-SEC-740
func (s *Shared) vouched(l *liveDesk) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.step && s.given && !l.r.s.factorSession
}

// vouch notes that a step of a workflow was given the passphrase.
func (s *Shared) vouch() {
	s.mu.Lock()
	s.given = s.given || s.step
	s.mu.Unlock()
}

// use runs fn over the open workspace, to read it only.
func (s *Shared) use(fn func(*liveDesk) error) error {
	s.mu.Lock()
	l := s.live
	if l == nil || s.ending {
		s.mu.Unlock()
		return uidesk.ErrClosed
	}
	s.readers++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.readers--
		s.signal()
		s.mu.Unlock()
	}()
	return fn(l)
}

// viewTime bounds one reading of the lists.
const viewTime = 30 * time.Second

// View implements uidesk.Source.
func (s *Shared) View(ctx context.Context) (v uidesk.View, err error) {
	ctx, cancel := context.WithTimeout(ctx, viewTime)
	defer cancel()
	err = s.use(func(l *liveDesk) error {
		var err error
		v, err = l.r.deskView(ctx, l, s)
		return safeError(err)
	})
	return v, err
}

// remember keeps what an explicit lookup found, for as long as the program runs.
func (s *Shared) remember(p party.Fingerprint, address, text string) {
	s.mu.Lock()
	s.handles[p] = seenHandle{address, text}
	s.mu.Unlock()
}

// handle is what was found earlier at this address of p, "" when nobody looked.
func (s *Shared) handle(p party.Fingerprint, address string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.handles[p]; h.address == address {
		return h.text
	}
	return ""
}

// guard refuses to open the file a session holds: a second handle in this
// process is a mistake of the program, whatever led to it.
func (s *Shared) guard(o SealedOps) SealedOps {
	free := func(path string) error {
		return s.freeFile(path)
	}
	if open := o.Open; open != nil {
		o.Open = func(path string, p *secret.Buffer, oo OpenOptions) (SealedStore, error) {
			if err := free(path); err != nil {
				return nil, err
			}
			return open(path, p, oo)
		}
	}
	if open := o.OpenRecovery; open != nil {
		o.OpenRecovery = func(path string, p *secret.Buffer, oo OpenOptions) (SealedStore, error) {
			if err := free(path); err != nil {
				return nil, err
			}
			return open(path, p, oo)
		}
	}
	if open := o.OpenFactors; open != nil {
		o.OpenFactors = func(path string, in FactorOpen, oo OpenOptions) (SealedStore, error) {
			if err := free(path); err != nil {
				return nil, err
			}
			return open(path, in, oo)
		}
	}
	return o
}

func (s *Shared) freeFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		return nil
	}
	a, _ := filepath.Abs(path)
	if b, _ := filepath.Abs(s.live.file()); a != b {
		return nil
	}
	return errors.New("internal error: the workspace is open already in this program; nothing was opened a second time")
}

// ---- the command's side ------------------------------------------------------

// takeTurn is enter for a command of the tree. Without a shared workspace, and for a
// command that opens nothing, it does nothing.
func (a *app) takeTurn(cmd *cobra.Command) (release func(), err error) {
	path, class := commandPath(cmd), StateAccess(cmd)
	if a.d.Shared == nil || (class == StateNone && !opensItself[path]) {
		return func() {}, nil
	}
	loan, done, err := a.d.Shared.enter(cmd.Context(), path, class, a.note)
	if err != nil {
		return nil, err
	}
	a.loan, a.loanQuiet = loan, loan != nil && (quietBesideSession[path] || a.d.Shared.vouched(loan))
	return func() { a.loan = nil; done() }, nil
}

// openLoan is open for a command that is lent the session's workspace. The
// operator is asked for the credential as always, except by a command of
// quietBesideSession; the answer is compared with the one the session was opened with.
//
// spec: SPO-Xmail-SEC-011
func (a *app) openLoan(ctx context.Context) (*session, error) {
	l := a.loan
	held := l.r.s
	s := &session{Store: labels.Named(held.Anchored), Anchored: held.Anchored, Sealed: held.Sealed, factorSession: held.factorSession,
		log: noticeLog{a: a, st: held.Sealed, shown: len(held.Sealed.Notices()), keep: true}}
	if held.factorSession {
		if a.unlock == "" {
			a.unlock = l.r.a.unlock
		}
		if !a.loanQuiet {
			ra, ok := held.Sealed.(FactorReauth)
			if !ok {
				return nil, errors.New("this workspace unlocks through factors, and they cannot be asked again here: stop the session first")
			}
			if err := ra.Reauthenticate(ctx, a.factorOpen()); err != nil {
				a.destroyPINs()
				return nil, fmt.Errorf("the factors were not presented again, so nothing was opened: %w", err)
			}
		}
	} else if a.loanQuiet {
		p, err := cloneSecret(held.Pass)
		if err != nil {
			return nil, err
		}
		s.Pass = p
	} else {
		p, err := a.readPassphrase(ctx)
		if err != nil {
			return nil, err
		}
		if !equalSecrets(held.Pass, p) {
			p.Destroy()
			return nil, ErrWrongPassphrase
		}
		s.Pass = p
		a.d.Shared.vouch()
	}
	if cf, ok := held.Sealed.(ColdFactors); ok {
		cf.SetColdSource(a.coldOpen())
	}
	return s, nil
}

func cloneSecret(b *secret.Buffer) (*secret.Buffer, error) {
	return secret.Fill(b.Len(), func(dst []byte) error {
		return b.Use(func(src []byte) error { copy(dst, src); return nil })
	})
}

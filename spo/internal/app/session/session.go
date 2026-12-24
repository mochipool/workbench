// Package session runs the peer link for an operator: the one loop behind
// `spo session` and `spo serve` (ADR 0016 decision 3; spec/extensions/Xmail.md). It
// sees who is online, hands every waiting envelope of the outbox to its recipient
// when that recipient is connected, takes what peers send, and tells the caller
// what happened. All its state is in the store; what a crash loses is only when a
// peer was last seen.
//
// It decides nothing for the operator. No use case that approves, declines,
// signs or answers is reachable from here (a test reads the source for it): what
// arrives waits in the store.
package session

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"sync"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Kind is what an Event says.
type Kind int

const (
	// Online and Offline: the connection with a peer's device came up or ended.
	Online Kind = iota + 1
	Offline
	// Delivered: the peer's device acknowledged Item.
	Delivered
	// NotAcknowledged: Item was sent and no acknowledgement came. It stays and is
	// sent again.
	NotAcknowledged
	// Expired: the time of Item ran out before it was delivered.
	Expired
	// Received: Handled says what an envelope of a peer did, a refusal included.
	Received
	// NotTaken: an envelope could not be taken now (Err); its sender keeps it.
	NotTaken
	// GivenToHolder: Item was given to Peer, who may hold it for its recipient; that
	// it holds it is a message of its own (Received). HandedOver: Held, which this
	// device held for Peer, is with Peer's device.
	GivenToHolder
	HandedOver
	// TooMany: Peer sends more than it may, so its envelopes are declined for now.
	TooMany
	// Fault: something here failed (Err); the session goes on.
	Fault
)

// Event is one thing that happened, for the operator's screen.
type Event struct {
	Kind Kind
	At   time.Time
	// Peer is the party it is about; zero for a Fault of this device.
	Peer    party.Fingerprint
	Item    mail.OutItem
	Held    mail.HeldItem
	Handled appmail.Handled
	Err     error
}

// Keeper is the part of the use cases that this device needs to hold mail for
// others and to have its own held (ADR 0017). multisig.Node is one. With no grant
// it does nothing.
type Keeper interface {
	HoldJobs(ctx context.Context, online, away func(party.Fingerprint) bool) ([]mail.HoldJob, error)
	DoHold(ctx context.Context, j mail.HoldJob, send func(ctx context.Context, to party.Fingerprint, envelope []byte) error) error
	KeepHolds(ctx context.Context) error
}

// Turns is a workspace that other computers and commands write meanwhile
// (app/workstate). What a peer sends is judged on the current state and
// acknowledged when its effect is part of the workspace; nothing is sent that is
// not part of it.
type Turns interface {
	// Hold gives a context in which everything read is current and everything
	// written is one change; end returns when that change is stored, or why not.
	Hold(ctx context.Context) (held context.Context, end func() error, err error)
	// Settled returns when all that this process shows is stored.
	Settled(ctx context.Context) error
	// Watch returns with an error when the workspace cannot be used any more, and
	// with nil when ctx ends.
	Watch(ctx context.Context) error
}

// Session is one run of the link. Link, Outbox, Handle, Clock and Timers are required.
type Session struct {
	Link   peerport.Link
	Outbox appmail.Outbox
	// Handle commits the effect of one envelope or its refusal
	// (multisig.Desk.Handle). An error means that nothing was committed.
	Handle appmail.Handler
	Clock  ports.Clock
	// Timers measures every wait; Clock is the time a record gets.
	Timers ports.Timers
	// Keeper may be nil: then nothing is held or given to a holder.
	Keeper Keeper
	// Turns is nil for a workspace on this computer: a commit there is the whole of
	// it.
	Turns Turns
	// Housekeep runs once a minute: the coordinator closes what ended. May be nil.
	Housekeep func(ctx context.Context) error
	// Event is told what happened, one call at a time. May be nil.
	Event func(Event)

	// Poll is how often the outbox is read for what another command queued (3 s);
	// Retry is the wait after n failed deliveries in a row (mail.RetryAfter). Tests
	// shorten them.
	Poll  time.Duration
	Retry func(n int) time.Duration
	// HoldAfter is how long a peer is not connected before its mail is given to a
	// holder (mail.HoldAfter).
	HoldAfter time.Duration

	mu     sync.Mutex
	evmu   sync.Mutex
	peers  map[party.Fingerprint]*peerState
	kick   chan struct{}
	begun  time.Time
	start  time.Time       // begun, by this computer's own clock
	told   map[string]bool // ids reported as expired
	faults map[string]time.Time
	quota  quotas
}

type peerState struct {
	session uint64 // 0: offline
	last    time.Time
	busy    bool
	gone    time.Time // when the connection ended, by this computer's own clock
	fails   int
	next    time.Time // no delivery before
}

const (
	handleTimeout = 90 * time.Second // under the sender's two minutes
	handlers      = 8
	routesEvery   = 10 * time.Minute // well under mail.OnlineFresh
	faultEvery    = time.Minute      // the same fault is told once in this time
)

func (s *Session) emit(e Event) {
	if s.Event == nil {
		return
	}
	e.At = s.Clock.Now()
	s.evmu.Lock()
	defer s.evmu.Unlock()
	s.Event(e)
}

// fault reports an error of this device, the same one at most once a minute.
func (s *Session) fault(err error) {
	s.mu.Lock()
	last, seen := s.faults[err.Error()]
	if !seen || s.Timers.Mono().Sub(last) >= faultEvery {
		if len(s.faults) > 100 {
			clear(s.faults)
		}
		s.faults[err.Error()] = s.Timers.Mono()
		seen = false
	}
	s.mu.Unlock()
	if !seen {
		s.emit(Event{Kind: Fault, Err: err})
	}
}

func (s *Session) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run runs until ctx ends, which is not an error, or until the link ends by
// itself, which is. It returns when no goroutine of it runs any more. It does not
// close the link: the caller does, and passes on Close's error.
//
// spec: SPO-Xmail-IF-003, SPO-Xmail-INV-003
func (s *Session) Run(ctx context.Context) error {
	if s.Clock == nil || s.Timers == nil {
		return errors.New("session: no clock was given")
	}
	if s.Poll == 0 {
		s.Poll = 3 * time.Second
	}
	if s.Retry == nil {
		s.Retry = mail.RetryAfter
	}
	s.peers, s.kick, s.told, s.faults = map[party.Fingerprint]*peerState{}, make(chan struct{}, 1), map[string]bool{}, map[string]time.Time{}
	s.begun, s.start = s.Clock.Now(), s.Timers.Mono()
	if s.HoldAfter == 0 {
		s.HoldAfter = mail.HoldAfter
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if err := s.startRoutes(ctx); err != nil {
		return err
	}
	var wg sync.WaitGroup
	loop := func(f func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(ctx); err != nil && ctx.Err() == nil {
				cancel(err)
			}
		}()
	}
	loop(s.presence)
	loop(s.receive)
	loop(func(ctx context.Context) error { return s.drain(ctx, &wg) })
	loop(s.housekeeping)
	if s.Turns != nil {
		loop(s.Turns.Watch)
	}
	wg.Wait()
	s.endRoutes(context.WithoutCancel(ctx))
	if err := context.Cause(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

// ---- who is online ---------------------------------------------------------------

func (s *Session) presence(ctx context.Context) error {
	p := s.Link.Presence()
	for {
		s.see(ctx, p)
		var err error
		if p, err = s.Link.WaitPresence(ctx, p.Version); err != nil {
			return err
		}
	}
}

func (s *Session) see(ctx context.Context, p peerport.Presence) {
	now := s.Clock.Now()
	var evs []Event
	s.mu.Lock()
	seen := map[party.Fingerprint]bool{}
	for _, x := range p.Peers {
		seen[x.Party] = true
		st := s.peers[x.Party]
		if st == nil {
			st = &peerState{}
			s.peers[x.Party] = st
		}
		session := x.Session
		if !x.State.Online {
			session = 0
		}
		if session == st.session {
			continue
		}
		if st.session != 0 {
			st.last, st.gone = now, s.Timers.Mono()
			if session == 0 {
				evs = append(evs, Event{Kind: Offline, Peer: x.Party})
			}
		}
		if session != 0 {
			if st.session == 0 {
				evs = append(evs, Event{Kind: Online, Peer: x.Party})
			}
			st.last, st.fails, st.next = now, 0, time.Time{} // a new connection: try at once
		}
		st.session = session
	}
	for fp, st := range s.peers {
		if !seen[fp] { // revoked, or replaced by a rotation
			if st.session != 0 {
				st.session, st.last, st.gone = 0, now, s.Timers.Mono()
				evs = append(evs, Event{Kind: Offline, Peer: fp})
			}
			if !st.busy {
				delete(s.peers, fp)
			}
		}
	}
	s.mu.Unlock()
	if len(evs) > 0 {
		s.saveRoutes(ctx, false)
	}
	for _, e := range evs {
		s.emit(e)
	}
	s.wake()
}

// startRoutes clears the "online" an earlier run may have left: it ended without a
// goodbye.
func (s *Session) startRoutes(ctx context.Context) error {
	return s.updateRoutes(ctx, func(old map[party.Fingerprint]mail.Route) map[party.Fingerprint]mail.Route {
		for fp, r := range old {
			r.Online = false
			old[fp] = r
		}
		return old
	})
}

// endTime bounds the last note of who was online: a session does not wait for a
// workspace that another command has.
const endTime = 10 * time.Second

func (s *Session) endRoutes(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, endTime)
	defer cancel()
	s.saveRoutes(ctx, true)
}

func (s *Session) saveRoutes(ctx context.Context, end bool) {
	now := s.Clock.Now()
	seen := map[party.Fingerprint]mail.Route{}
	s.mu.Lock()
	for fp, st := range s.peers {
		r := mail.Route{LastOnline: st.last, Online: st.session != 0 && !end}
		if st.session != 0 {
			r.LastOnline = now
		}
		seen[fp] = r
	}
	s.mu.Unlock()
	if err := s.updateRoutes(ctx, func(map[party.Fingerprint]mail.Route) map[party.Fingerprint]mail.Route { return seen }); err != nil && ctx.Err() == nil {
		s.fault(err)
	}
}

// updateRoutes writes who was online when, and nothing when that is what is there.
// It is a record of the moment, so it does not wait to be stored.
func (s *Session) updateRoutes(ctx context.Context, change func(map[party.Fingerprint]mail.Route) map[party.Fingerprint]mail.Route) error {
	differs := false
	if err := s.Outbox.Store.View(ctx, func(r ports.NamedReader) error {
		old, err := appmail.Routes(r)
		if err != nil {
			return err
		}
		was := maps.Clone(old)
		differs = !maps.EqualFunc(was, change(old), func(a, b mail.Route) bool {
			return a.Online == b.Online && a.LastOnline.Equal(b.LastOnline)
		})
		return nil
	}); err != nil || !differs {
		return err
	}
	return s.Outbox.Store.Update(ports.Soon(ctx), func(w ports.NamedWriter) error {
		ps, err := s.Outbox.Parties.List(w)
		if err != nil {
			return err
		}
		active := map[party.Fingerprint]bool{}
		for _, p := range ps {
			active[p.Fingerprint] = p.Active()
		}
		old, err := appmail.Routes(w)
		if err != nil {
			return err
		}
		return appmail.SaveRoutes(w, change(old), func(fp party.Fingerprint) bool { return active[fp] })
	})
}

// ---- what arrives ----------------------------------------------------------------

// receive hands every envelope to Handle and answers its sender: an
// acknowledgement once its effect or its refusal is committed, and for a repeat
// too; otherwise a decline, so that the sender's device keeps it. On a shared
// workspace "committed" is stored where the workspace is.
//
// spec: SPO-Xmail-INV-004, SPO-Xmail-INV-005, SPO-Xmail-INV-025
func (s *Session) receive(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, handlers)
	for {
		d, err := s.Link.Receive(ctx)
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			_ = d.Decline()
			return ctx.Err()
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			s.take(ctx, d)
		}()
	}
}

func (s *Session) take(ctx context.Context, d peerport.Delivery) {
	if first, wait := s.quota.over(d.From, s.Timers.Mono()); wait {
		_ = d.Decline() // unread: the sender's device keeps it and offers it again
		if first {
			s.emit(Event{Kind: TooMany, Peer: d.From})
		}
		return
	}
	hctx, cancel := context.WithTimeout(ctx, handleTimeout)
	defer cancel()
	h, err := s.handle(hctx, d.Received)
	if err != nil {
		_ = d.Decline() // an error only says that the connection ended: the sender keeps it either way
		if ctx.Err() == nil {
			s.emit(Event{Kind: NotTaken, Peer: d.From, Err: err})
		}
		return
	}
	if h.Later {
		_ = d.Decline()
	} else {
		_ = d.Ack()
	}
	s.quota.took(d.From, idle(h), s.Timers.Mono())
	s.emit(Event{Kind: Received, Peer: d.From, Handled: h})
	s.wake() // it may have queued an answer
}

// handle is Handle, on a shared workspace as one turn of it.
func (s *Session) handle(ctx context.Context, rcv envelopeport.Received) (appmail.Handled, error) {
	if s.Turns == nil {
		return s.Handle(ctx, rcv)
	}
	held, end, err := s.Turns.Hold(ctx)
	if err != nil {
		return appmail.Handled{}, err
	}
	h, err := s.Handle(held, rcv)
	if eerr := end(); err == nil {
		err = eerr
	}
	return h, err
}

// send is the link's Send, for what is stored already: a peer must not get what this
// workspace may yet turn out not to have said.
//
// spec: SPO-Xmail-INV-025
func (s *Session) send(ctx context.Context, to party.Fingerprint, envelope []byte) error {
	if s.Turns != nil {
		if err := s.Turns.Settled(ctx); err != nil {
			return err
		}
	}
	return s.Link.Send(ctx, to, envelope)
}

// ---- what waits ------------------------------------------------------------------

func (s *Session) drain(ctx context.Context, wg *sync.WaitGroup) error {
	t := s.Timers.NewTicker(s.Poll)
	defer t.Stop()
	for {
		if err := s.round(ctx, wg); err != nil && ctx.Err() == nil {
			s.fault(err)
		}
		select {
		case <-s.kick:
		case <-t.C():
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// round reads the outbox, reports what expired, and starts a delivery run for each
// connected peer that has mail, has no run already and is not in a wait after a
// failure. Peers do not hold each other up.
func (s *Session) round(ctx context.Context, wg *sync.WaitGroup) error {
	all, err := s.Outbox.All(ctx)
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	mine := map[party.Fingerprint][]mail.OutItem{}
	for _, it := range all {
		to, ok := recipient(it)
		if !ok {
			continue
		}
		switch it.State(now) {
		case mail.Expired:
			if it.Expires >= s.begun.Unix() && !s.told[it.ID] && !mail.Housekeeping(party.Type(it.Type)) { // what ran out before is the command's to list
				s.told[it.ID] = true
				s.emit(Event{Kind: Expired, Peer: to, Item: it})
			}
		case mail.Waiting, mail.Sent:
			if !it.Delivered && !it.NeverOverNetwork {
				mine[to] = append(mine[to], it)
			}
		}
	}
	holds := map[party.Fingerprint][]mail.HoldJob{}
	if s.Keeper != nil {
		jobs, err := s.Keeper.HoldJobs(ctx, s.online, s.away)
		if err != nil {
			return err
		}
		for _, j := range jobs {
			holds[j.Send] = append(holds[j.Send], j)
			if _, ok := mine[j.Send]; !ok {
				mine[j.Send] = nil // a run for it, though it has no mail of its own
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for fp, items := range mine {
		st := s.peers[fp]
		if st == nil || st.session == 0 || st.busy || s.Timers.Mono().Before(st.next) || ctx.Err() != nil {
			continue
		}
		st.busy = true
		wg.Add(1)
		go func(session uint64) {
			defer wg.Done()
			failed := s.deliver(ctx, fp, session, items)
			failed = s.hold(ctx, fp, session, holds[fp]) || failed
			s.mu.Lock()
			st.busy = false
			switch {
			case !failed:
				st.fails = 0
			case st.session == session: // else a new connection already cleared it
				st.fails++
				st.next = s.Timers.Mono().Add(s.Retry(st.fails))
			}
			s.mu.Unlock()
		}(st.session)
	}
	return nil
}

func recipient(it mail.OutItem) (party.Fingerprint, bool) {
	var fp party.Fingerprint
	b, err := hex.DecodeString(it.To)
	if err != nil || len(b) != len(fp) {
		return fp, false
	}
	copy(fp[:], b)
	return fp, true
}

// online reports a connected peer. away reports one that has not been connected for
// HoldAfter, so that a holder is not used for a peer that is about to come.
func (s *Session) online(fp party.Fingerprint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.peers[fp]
	return st != nil && st.session != 0
}

func (s *Session) away(fp party.Fingerprint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	since := s.start
	if st := s.peers[fp]; st != nil {
		if st.session != 0 {
			return false
		}
		if st.gone.After(since) {
			since = st.gone
		}
	}
	return s.Timers.Mono().Sub(since) >= s.HoldAfter
}

// hold does what is to be done with a connected peer for a holder, one thing at a
// time, after this device's own mail to it. When one is not acknowledged, what
// belongs to the same other party waits, and the rest goes.
//
// spec: SPO-Xmail-IF-042
func (s *Session) hold(ctx context.Context, fp party.Fingerprint, session uint64, jobs []mail.HoldJob) (failed bool) {
	held := map[party.Fingerprint]bool{}
	for _, j := range jobs {
		if held[j.Party] {
			continue
		}
		if ctx.Err() != nil || !s.connected(fp, session) {
			return failed
		}
		err := s.Keeper.DoHold(ports.Soon(ctx), j, s.send)
		switch {
		case err == nil && j.Give:
			s.emit(Event{Kind: GivenToHolder, Peer: fp, Item: j.Item})
		case err == nil:
			s.emit(Event{Kind: HandedOver, Peer: fp, Held: j.Held})
		case errors.Is(err, mail.ErrNotDue):
		case errors.Is(err, envelopeport.ErrNoRoute), errors.Is(err, envelopeport.ErrClosed), ctx.Err() != nil:
			return failed
		default:
			held[j.Party], failed = true, true
			if !errors.Is(err, peerport.ErrNotAcknowledged) {
				s.fault(err)
			}
		}
	}
	return failed
}

func (s *Session) connected(fp party.Fingerprint, session uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.peers[fp]
	return st != nil && st.session == session
}

// deliver sends a peer its items in the order they were queued, one at a time,
// each waiting for its acknowledgement. When one is not acknowledged, the later ones
// of the same type are held back, so their order stays, and the others still go: a
// peer that cannot take one thing now is not cut off from the rest. failed asks for a
// wait before the next run.
//
// spec: SPO-Xmail-INV-003, SPO-Xmail-INV-004
func (s *Session) deliver(ctx context.Context, fp party.Fingerprint, session uint64, items []mail.OutItem) (failed bool) {
	held := map[string]bool{}
	for _, it := range items {
		if held[it.Type] {
			continue
		}
		if ctx.Err() != nil || !s.connected(fp, session) {
			return failed
		}
		err := s.Outbox.Deliver(ports.Soon(ctx), it.ID, s.send, func(err error) bool {
			return errors.Is(err, peerport.ErrNotAcknowledged) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
		})
		switch {
		case err == nil:
			s.emit(Event{Kind: Delivered, Peer: fp, Item: it})
		case errors.Is(err, mail.ErrNotDue):
		case errors.Is(err, envelopeport.ErrNoRoute), errors.Is(err, envelopeport.ErrClosed), ctx.Err() != nil:
			return failed // nothing was sent, or the session is ending
		case errors.Is(err, peerport.ErrNotAcknowledged):
			held[it.Type], failed = true, true
			s.emit(Event{Kind: NotAcknowledged, Peer: fp, Item: it, Err: err})
		default:
			held[it.Type], failed = true, true
			s.fault(err)
		}
	}
	return failed
}

func (s *Session) housekeeping(ctx context.Context) error {
	keep, routes := s.Timers.NewTicker(time.Minute), s.Timers.NewTicker(routesEvery)
	defer keep.Stop()
	defer routes.Stop()
	for {
		if s.Keeper != nil {
			if err := s.Keeper.KeepHolds(ctx); err != nil && ctx.Err() == nil {
				s.fault(err)
			}
		}
		if s.Housekeep != nil {
			if err := s.Housekeep(ctx); err != nil && ctx.Err() == nil {
				s.fault(err)
			}
		}
		select {
		case <-keep.C():
		case <-routes.C():
			s.saveRoutes(ctx, false)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

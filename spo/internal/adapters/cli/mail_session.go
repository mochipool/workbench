package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	mailsession "github.com/mochipool/workbench/spo/internal/app/session"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// `spo session` and `spo serve`: the same loop (app/session) over the peer link,
// with an operator watching or without one. Both take the workspace open as any
// other command does, and neither can approve, answer or sign: the signer they
// receive requests with is given no key to sign with and a gate that is always shut.

// shutGate is the approval gate of a session: there is no operator to ask.
//
// spec: SPO-Xmail-SEC-004
type shutGate struct{}

var errShutGate = errors.New("a session receives and delivers only: approve with spo party approve ID")

func (shutGate) Reauthenticate(context.Context, custody.KeyRef, [32]byte) error { return errShutGate }

// plansOnly is a signer directory that says which signer would answer for a key,
// which receiving a request needs to know, and gives out nothing that signs.
//
// spec: SPO-Xmail-SEC-004
type plansOnly struct{ keyport.SignerDirectory }

// profileOnly is a signer that cannot sign.
type profileOnly struct{ p custody.Profile }

func (s profileOnly) Profile() custody.Profile { return s.p }

func noSigning(s keyport.Signer, err error) (keyport.Signer, error) {
	if err != nil {
		return nil, err
	}
	return profileOnly{s.Profile()}, nil
}

func (d plansOnly) ForPlan() keyport.SignerDirectory {
	return plansOnly{keyport.ForPlan(d.SignerDirectory)}
}

func (d plansOnly) SignerFor(key custody.KeyRef) (keyport.Signer, error) {
	return noSigning(d.SignerDirectory.SignerFor(key))
}

func (d plansOnly) SignerForOperation(key custody.KeyRef, op custody.Operation) (keyport.Signer, error) {
	return noSigning(keyport.SignerForOperation(d.SignerDirectory, key, op))
}

func (d plansOnly) Connected(key custody.KeyRef) ([]keyport.ConnectedSigner, error) {
	cs, err := d.SignerDirectory.Connected(key)
	out := make([]keyport.ConnectedSigner, 0, len(cs))
	for _, c := range cs {
		c.Signer = profileOnly{c.Signer.Profile()}
		out = append(out, c)
	}
	return out, err
}

const sessionCannot = `It never approves or signs anything: what arrives waits in the inbox for you. It
sends what you queued, and by itself only the refusal of a request that fails a
check and the notice that a collection of yours has ended. A request for a pool
cold key is never sent this way and is refused when it arrives.`

func (a *app) sessionCommand() *cobra.Command {
	var f signerFlags
	cmd := &cobra.Command{
		Use:   "session",
		Short: "Meet your peers now: show who is online, deliver the outbox, receive the inbox",
		Long: `Connect to the enrolled parties you exchanged link cards with (spo party card) and
stay connected until you press Ctrl-C. There is no server between you: the two
devices talk to each other, end to end encrypted, and only envelopes that one
sealed to the other cross the connection (a relay may pass the encrypted packets
on when no direct way is found).

While it runs it says who comes and goes, delivers what waits in your outbox when
its recipient is online, and takes in what peers send; a text message is shown
as it arrives. Work on in another terminal: spo inbox, spo message NAME TEXT,
spo party review ID and spo party approve ID all work beside it, and what they
queue goes out within seconds.

` + sessionCannot + `

One of spo session and spo serve can run per workspace, over all computers when the
workspace is in a bucket. There too the other commands work beside it, on every
computer. Both need an identity
with a tailcat node key (spo party init makes one, except in offline mode or with
--tailcat=false; spo party rotate --tailcat adds one later). Not available in offline mode.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{uihint.Desk: uihint.DeskSession},
		RunE:        func(cmd *cobra.Command, _ []string) error { return a.runSession(cmd, &f, false) },
	}
	f.addSession(cmd)
	return cmd
}

func (a *app) serveCommand() *cobra.Command {
	var f signerFlags
	var check bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Stay reachable for your peers with nobody at the keyboard (service mode)",
		Long: `The same as spo session for a machine that stays on: receive what peers send into
the sealed inbox, acknowledge it, and deliver what waits in the outbox whenever a
peer comes online. It asks nothing while it runs. The text of a message is not
printed, because the output of a service is usually kept in a log: read it with
spo inbox.

` + sessionCannot + `

Starting it needs you. The workspace is opened as for any command: its passphrase
(typed, or on a descriptor with --passphrase-fd), a security key, or a Vault or
KMS slot. There is no unattended unlock, and no option to keep the passphrase in
a file: after a reboot the service waits until an operator opens the workspace
again. While it runs the opened workspace is in this process's memory, so run it
on a machine you trust as much as the one you sign on. See
docs/how-to/run-as-a-service.md for a systemd unit.

--check only looks at what can be seen without unlocking, and serves nothing: the
settings, what the mode needs, and that the workspace is where they say it is.
Use it before you ask an operator for a passphrase.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if check {
				return a.checkServe(cmd, &f)
			}
			return a.runSession(cmd, &f, true)
		},
	}
	f.addSession(cmd)
	cmd.Flags().BoolVar(&check, checkFlag, false, "check the settings and that the workspace is in reach, then exit; nothing is unlocked, changed or served")
	return cmd
}

func (f *signerFlags) addSession(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.snapshot, "own-snapshot", "", "an offline snapshot that YOU took on this machine, as this signer's own view of the UTxOs (as for spo party review). Without it, light mode uses its own provider; with neither, a signing request that arrives is refused, because a network peer must not make you sign blind")
	addChainFlags(cmd, &f.chain, false)
}

// checkFlag makes spo serve a preflight, which must not open a session on a
// workspace that is elsewhere (stateSetup).
const checkFlag = "check"

// sessionNeeds is what a session refuses to start without.
func sessionNeeds() []Need { return append([]Need{CapTxID, needNetwork{}}, signerNeeds...) }

// checkServe is spo serve --check: what would stop spo serve and can be seen
// without a credential. It opens no store and takes no lease.
//
// spec: SPO-Xmail-IF-060
func (a *app) checkServe(cmd *cobra.Command, f *signerFlags) error {
	spec := envSpec{flags: &f.chain, sealed: true, local: true, needs: append([]Need{CapParty}, sessionNeeds()...)}
	return a.withEnv(cmd, spec, func(ctx context.Context, _ *session, _ *Env, _ WireOptions) error {
		w := a.d.Out
		where, err := a.reachable(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "Settings: %s is read; what spo serve needs is there.\n", safePlain(filepath.Join(a.workspace, configFile)))
		fmt.Fprintf(w, "Workspace: %s\n", where)
		fmt.Fprintln(w, "Not checked, because it needs the unlock: the passphrase, this device's identity and its tailcat node key (spo party show), and the enrolled parties.")
		return nil
	})
}

// reachable says where the sealed workspace is, and fails when it cannot be had.
func (a *app) reachable(ctx context.Context) (string, error) {
	file := filepath.Join(a.workspace, WorkspaceFile)
	if a.place != nil {
		f, here := a.place.OnThisComputer()
		if !here {
			r, err := a.place.Report(ctx)
			if err != nil {
				return "", err
			}
			if r.Retired {
				return "", fmt.Errorf("the workspace at %s was moved away from there (spo store location)", safe(a.place.String()))
			}
			return safe(a.place.String()) + " answers.", nil
		}
		file = f
	}
	// The service writes it: a file it may only read would fail after the unlock.
	h, err := os.OpenFile(file, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("the workspace file cannot be opened for writing: %w", err)
	}
	defer h.Close()
	if st, err := h.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a workspace file", safe(file))
	}
	return safePlain(file) + " can be opened for writing.", nil
}

func (a *app) runSession(cmd *cobra.Command, f *signerFlags, service bool) error {
	needs := sessionNeeds()
	return a.party(cmd, &f.chain, needs, func(ctx context.Context, r *partyRun) error {
		r.passOn = passOnFlags(cmd)
		return r.session(ctx, f, service)
	})
}

// desk takes every envelope of a session. The keys this device holds are read
// again for each one, because another command may have added one since the start.
//
// spec: SPO-Xmail-IF-003, SPO-Xmail-SEC-004
func (r *partyRun) desk(ctx context.Context, f *signerFlags) (h multisig.Handler, recheck func(context.Context) (multisig.Rechecked, error), why string, err error) {
	co, err := r.coordinator()
	if err != nil {
		return nil, nil, "", err
	}
	sg, why, err := r.signer(ctx, f.snapshot, r.dirs("", ""))
	if err != nil {
		return nil, nil, "", mapSignerErr(err)
	}
	sg.Signers, sg.Gate = plansOnly{sg.Signers}, shutGate{}
	now := func(ctx context.Context) (multisig.Signer, error) {
		keys, err := loadStoreKeys(ctx, r.s.Store)
		s := sg
		if err == nil {
			s.Keys, s.Owned = keys, keys.Owned()
			s.Shared, err = r.sharedWallets(ctx, sg.NetworkMagic)
		}
		return s, err
	}
	h = func(ctx context.Context, rcv envelopeport.Received) (multisig.Handled, error) {
		s, err := now(ctx)
		if err != nil {
			return multisig.Handled{}, err
		}
		h, err := multisig.Desk{Coordinator: co, Signer: &s}.Handle(ctx, rcv)
		return h, mapSignerErr(err)
	}
	recheck = func(ctx context.Context) (multisig.Rechecked, error) {
		s, err := now(ctx)
		if err != nil {
			return multisig.Rechecked{}, err
		}
		return s.Recheck(ctx)
	}
	return h, recheck, why, nil
}

// recheckRequests checks again what this device could not check against the chain
// when it arrived, and says what came of it.
//
// spec: SPO-Xparty-INV-201
func (r *partyRun) recheckRequests(ctx context.Context, recheck func(context.Context) (multisig.Rechecked, error)) error {
	got, err := recheck(ctx)
	at := r.env.Clock.Now().UTC().Format(time.DateTime)
	for _, id := range got.Ready {
		fmt.Fprintf(r.a.d.Out, "%s  request %.8x is checked now: your chain provider answers again. Read it with: spo party review %.8x\n", at, id[:], id[:])
	}
	for _, id := range got.Refused {
		fmt.Fprintf(r.a.d.Out, "%s  request %.8x is checked now and was refused: spo party events says why. Its sender is not told\n", at, id[:])
	}
	return err
}

// session runs the peer link until ctx ends.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-IF-022
func (r *partyRun) session(ctx context.Context, f *signerFlags, service bool) (err error) {
	l, err := r.kit().Kit.Local(ctx)
	if err != nil {
		return partyIdentityErr(err)
	}
	id := l.Identity()
	l.Destroy()
	if sh, ok := r.a.state.(SharedState); ok && sh.SessionElsewhere() != nil {
		return r.lookOnly(ctx, deskSelf(id), "The session of this workspace runs in another place ("+safePlain(sh.SessionElsewhere().Error())+").")
	}
	turns, stop, err := r.a.share(ctx, r.s)
	if err != nil {
		return err
	}
	defer stop()
	handle, recheck, why, err := r.desk(ctx, f)
	if err != nil {
		return err
	}
	// The link must not wait for the terminal.
	faults := make(chan error, 16)
	link, err := r.startLink(ctx, !service && r.a.d.Shared != nil && r.activityOn(), func(err error) {
		select {
		case faults <- err:
		default:
		}
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if r.a.d.Shared != nil && !service && errors.Is(err, uidesk.ErrElsewhere) {
			return r.lookOnly(ctx, deskSelf(id), "The session of this workspace runs in another program ("+safePlain(err.Error())+").")
		}
		return err
	}
	defer registerLink(link)()
	w, errw := r.a.d.Out, r.a.d.Err
	retire := func() {}
	inside := r.a.d.Shared != nil && !service // the program goes on while this runs
	if inside {
		retire = r.a.d.Shared.publish(&liveDesk{r: r, link: link, self: deskSelf(id), flags: r.passOn})
		defer retire()
	}
	switch {
	case inside:
		fmt.Fprintf(w, "Session of %s (%s).\n", safeText(id.Label), id.Fingerprint())
	case service:
		fmt.Fprintf(w, "Serving as %s (%s).\n", safeText(id.Label), id.Fingerprint())
	default:
		fmt.Fprintf(w, "Session of %s (%s). Ctrl-C ends it.\n", safeText(id.Label), id.Fingerprint())
	}
	fmt.Fprintf(w, "This device's own chain view, for signing requests: %s.\n", why)
	r.printPeersAndBacklog(ctx)
	done := make(chan struct{})
	quit := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case err := <-faults:
				fmt.Fprintf(errw, "note: %s\n", safePlain(err.Error()))
			case <-quit:
				return
			}
		}
	}()
	s := mailsession.Session{Link: link, Outbox: r.node().Outbox(), Handle: handle, Clock: r.env.Clock, Timers: r.env.Timers, Keeper: r.node(), Turns: turns, Poll: r.kit().Link.OutboxPoll,
		// On a shared workspace each write in here takes a turn of its own, and what
		// is printed is stored. The chain is read between turns, not in one.
		Housekeep: func(ctx context.Context) error {
			r.sweepNotices(ctx)
			return r.recheckRequests(ctx, recheck)
		},
		Event: func(e mailsession.Event) { r.printSessionEvent(context.WithoutCancel(ctx), e, service || inside) }}
	err = s.Run(ctx)
	cerr := link.Close()
	close(quit)
	<-done
	if n, qerr := r.waitingItems(context.WithoutCancel(ctx)); qerr == nil && n > 0 {
		fmt.Fprintf(w, "%d item(s) still wait in the outbox; they go in the next session. See: spo outbox\n", n)
	}
	if service {
		fmt.Fprintln(w, "Stopped serving.")
	} else {
		fmt.Fprintln(w, "Session ended.")
	}
	if errors.Is(cerr, peerport.ErrTunnelStuck) {
		cerr = errors.Join(cerr, uidesk.ErrStuck)
	}
	if cerr != nil {
		cerr = fmt.Errorf("closing the peer link: %w", cerr)
	}
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		err = nil // Ctrl-C while the link was still being made is an ordinary end
	}
	return errors.Join(err, cerr)
}

// latelyExpired counts what ran out while no session was open to say so.
//
// spec: SPO-Xmail-INV-002
func (r *partyRun) latelyExpired(ctx context.Context) (n int) {
	items, _ := r.node().Outbox().All(ctx) // the count is a courtesy: spo outbox reports the error
	now := r.env.Clock.Now()
	for _, it := range items {
		if it.State(now) == mail.Expired && it.Expires > now.AddDate(0, 0, -7).Unix() {
			n++
		}
	}
	return n
}

func (r *partyRun) waitingItems(ctx context.Context) (int, error) {
	items, err := r.node().Outbox().All(ctx)
	n := 0
	for _, it := range items {
		if !it.State(r.env.Clock.Now()).Done() {
			n++
		}
	}
	return n, err
}

// printPeersAndBacklog says at the start whom this device can meet, what waits for
// them and what waits here.
func (r *partyRun) printPeersAndBacklog(ctx context.Context) {
	w := r.a.d.Out
	if svc, err := r.linkService(); err == nil {
		if ro, err := svc.Roster(ctx); err == nil {
			routes, _ := r.routes(ctx)
			hints := r.unaccepted(ctx)
			if len(ro.Peers) == 0 {
				fmt.Fprintln(w, "No enrolled party can be reached over the link: enroll one whose identity has a tailcat node key, and exchange link cards (spo party card --help).")
			}
			for _, p := range ro.Peers {
				seen := "has not been online yet"
				if t := routes[p.Party].LastOnline; !t.IsZero() {
					seen = "was last online at " + mail.Clock(t)
				}
				if h := hints[p.Party]; h != "" {
					fmt.Fprintf(w, "  %s\n", h)
					continue
				}
				switch {
				case p.Dial == (party.NodeKey{}) && !p.HasAddress:
					seen = "cannot be reached: import a link card of theirs (spo party card import FILE), and give them yours (spo party card export FILE --for " + p.Name + ")"
				case p.Dial == (party.NodeKey{}):
					seen += "; you have an invitation only, so they cannot connect to you: exchange link cards (spo party card --help)"
				}
				fmt.Fprintf(w, "  %s %s\n", p.Name, seen)
			}
		}
	}
	if n, err := r.waitingItems(ctx); err == nil {
		fmt.Fprintf(w, "Outbox: %d waiting (spo outbox).", n)
	}
	unread := 0
	if es, err := r.entries(ctx); err == nil {
		for _, e := range es {
			if !e.Read {
				unread++
			}
		}
	}
	if todo, err := r.waitingForYou(ctx); err == nil {
		fmt.Fprintf(w, " Inbox: %d unread, %d for your decision (spo inbox).", unread, len(todo))
	}
	fmt.Fprintln(w)
	if n := r.latelyExpired(ctx); n > 0 {
		fmt.Fprintf(w, "%d item(s) you sent ran out of time in the last 7 days and were never delivered: spo outbox\n", n)
	}
	for _, s := range r.proofNotices(ctx) {
		fmt.Fprintf(w, "%s.\n", s)
	}
	fmt.Fprintln(w, "Times are UTC.")
}

// printSessionEvent is one line for what happened. A note's own text is shown in a
// session and never by the service, whose output usually ends in a log that is
// not sealed.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-IF-022
func (r *partyRun) printSessionEvent(ctx context.Context, e mailsession.Event, service bool) {
	names, _ := r.peerNames(ctx)
	who := peerName(names, e.Peer)
	item := fmt.Sprintf("the %s %.8s", itemTypeText(e.Item), e.Item.ID)
	var text string
	out := r.a.d.Out
	switch e.Kind {
	case mailsession.Online:
		text = who + " is online"
	case mailsession.Offline:
		text = who + " is offline"
	case mailsession.Delivered:
		if mail.Housekeeping(party.Type(e.Item.Type)) {
			return
		}
		text = fmt.Sprintf("%s was delivered to %s's device", item, who)
	case mailsession.NotAcknowledged:
		text = fmt.Sprintf("%s's device did not acknowledge %s; it stays in the outbox and is sent again", who, item)
	case mailsession.GivenToHolder:
		text = fmt.Sprintf("%s for %s, who is away, was given to %s's device to hold; it is not delivered", item, peerName(names, fpHex(e.Item.To)), who)
	case mailsession.HandedOver:
		text = fmt.Sprintf("an envelope of %s that this device held was handed over to %s's device", peerName(names, e.Held.From), who)
	case mailsession.Expired:
		text = fmt.Sprintf("%s for %s expired: it was not delivered and is not sent any more", item, peerName(names, fpHex(e.Item.To)))
	case mailsession.Received:
		if e.Handled.HasSender {
			who = peerName(names, e.Handled.Sender)
		} else {
			who = ""
		}
		text = handledText(e.Handled, who)
		switch {
		case e.Handled.Keeper != (party.Fingerprint{}):
			text += "; " + peerName(names, e.Handled.Keeper) + "'s device had held it"
		case e.Handled.Effect == "holding":
			text += " for " + peerName(names, e.Handled.About)
		}
		if e.Handled.Later {
			text += "; the sender's device keeps it and sends it again"
		}
	case mailsession.TooMany:
		out, text = r.a.d.Err, "note: "+who+"'s device sends more than one peer may, so what it sends now is left with it, unread; it offers it again and is let in as time passes. If you do not know why, ask "+who+"; spo party revoke ends it"
	case mailsession.NotTaken:
		out, text = r.a.d.Err, fmt.Sprintf("could not take an envelope of %s now, so their device keeps it and sends it again: %s", who, safePlain(e.Err.Error()))
	default:
		out, text = r.a.d.Err, "note: "+safePlain(e.Err.Error())
	}
	fmt.Fprintf(out, "%s  %s\n", e.At.UTC().Format(time.DateTime), text)
	if e.Kind == mailsession.Received && e.Handled.Effect == "note" && !e.Handled.Refused && !service {
		printNote(out, e.Handled.Text, noteCols(r.a.term))
	}
	if e.Kind == mailsession.Received && e.Handled.Filled != "" {
		if c, err := loadCollection(ctx, r.s.Store, r.env.TxIDs, signing.Ref{Kind: e.Handled.FilledKind, Name: e.Handled.Filled}); err == nil {
			cols, _ := geometry(r.a.term)
			fmt.Fprintf(out, "  %s\n", safePlain(e.Handled.Filled))
			printSignatures(out, signaturesOf(ctx, r.s.Store, r.env, c), cols)
		}
	}
}

// ---- a rotation handed over while the old identity still connects --------------

// rotationWait is how long party rotate --link waits for the peers.
var rotationWait = time.Minute

// deliverAnnouncements gives each announcement to its recipient's device over the
// link and reports the ones acknowledged. It waits for a peer that is offline
// until rotationWait is over.
//
// spec: SPO-Xmail-IF-005
func (r *partyRun) deliverAnnouncements(ctx context.Context, link peerport.Link, as []partyport.SealedAnnouncement) map[party.MessageID]bool {
	ctx, cancel := context.WithTimeout(ctx, rotationWait)
	defer cancel()
	names, _ := r.peerNames(ctx)
	type result struct {
		a   partyport.SealedAnnouncement
		err error
	}
	got := make(chan result, len(as))
	for _, a := range as {
		go func() {
			err := link.Connect(ctx, a.To)
			if err == nil {
				err = link.Send(ctx, a.To, a.Envelope)
			}
			got <- result{a, err}
		}()
	}
	out := map[party.MessageID]bool{}
	for range as {
		x := <-got
		if x.err == nil {
			out[x.a.ID] = true
			fmt.Fprintf(r.a.d.Out, "  announced to %s's device\n", peerName(names, x.a.To))
			continue
		}
		why := "not online"
		if !errors.Is(x.err, context.DeadlineExceeded) {
			why = strings.TrimSpace(safePlain(x.err.Error()))
		}
		fmt.Fprintf(r.a.d.Out, "  not announced to %s (%s): it needs the file\n", peerName(names, x.a.To), why)
	}
	return out
}

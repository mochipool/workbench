package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"image"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// The live lists of an open workspace (package uidesk), as an interactive driver
// shows them beside its commands. They are read, and nothing else: no list marks,
// drops or sends anything, and none asks a provider.

// deskCommand holds the workspace open so that its lists can be shown, with no
// connection to anybody. It is in the tree of a driver only.
//
// spec: SPO-Xmail-IF-031
func (a *app) deskCommand() *cobra.Command {
	return &cobra.Command{
		Use: "desk", Hidden: true, Args: cobra.NoArgs,
		Short:       "Hold the workspace open to show its inbox, outbox and peers, with no connection",
		Annotations: map[string]string{uihint.Desk: uihint.DeskLists},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				known, err := r.hasIdentity(ctx)
				if err != nil {
					return err
				}
				if !known { // a pool can be looked after without meeting anybody
					return r.lookOnly(ctx, "", "")
				}
				l, err := r.kit().Kit.Local(ctx)
				if err != nil {
					return partyIdentityErr(err)
				}
				self := deskSelf(l.Identity())
				l.Destroy()
				return r.lookOnly(ctx, self, "")
			})
		},
	}
}

// hasIdentity reports that this workspace has an identity to meet others with.
func (r *partyRun) hasIdentity(ctx context.Context) (have bool, err error) {
	err = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		have, err = rd.Exists(ports.NamedRef{Name: "local", Kind: ports.PartyIdentity})
		return err
	})
	return have, err
}

// lookOnly holds the workspace open, without the peer link, until ctx ends.
func (r *partyRun) lookOnly(ctx context.Context, self, why string) error {
	sh, w := r.a.d.Shared, r.a.d.Out
	if sh == nil {
		return fmt.Errorf("this command belongs to spo tui")
	}
	if !r.a.sharing {
		_, stop, err := r.a.share(ctx, r.s)
		if err != nil {
			return err
		}
		defer stop()
	}
	if why != "" {
		fmt.Fprintln(w, why)
	}
	fmt.Fprintln(w, "The lists are open, with no connection to your peers.")
	l := &liveDesk{r: r, self: self, flags: r.passOn}
	// a workspace kept elsewhere is opened without the right to change it
	if r.a.state != nil {
		l.readOnly = r.a.stateClass == StateReads
	}
	retire := sh.publish(l)
	defer retire()
	<-ctx.Done()
	fmt.Fprintln(w, "The lists are closed.")
	return nil
}

func deskSelf(id party.Identity) string {
	return safePlain(cut(id.Label, 40)) + " (" + id.Fingerprint().String() + ")"
}

// cut is s with at most n characters.
func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// passOnFlags are the flags of a session, as given, that say how a signing request
// is judged: the operator's own snapshot, --offline and the genesis files.
func passOnFlags(cmd *cobra.Command) []string {
	var out []string
	// VisitAll and Changed: the set LocalNonPersistentFlags builds does not know
	// which of its flags were given, so its Visit finds none.
	cmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Changed {
			return
		}
		switch f.Name {
		case "own-snapshot", "offline", "shelley-genesis", "byron-genesis", "byron-to-shelley-epochs":
			out = append(out, "--"+f.Name+"="+f.Value.String())
		}
	})
	return out
}

// The most lines a view carries of each list, and of one conversation. A list
// says how many it leaves out; the commands show all of them.
const (
	maxDeskLines = 5000
	maxThread    = 500
)

// deskView reads the lists.
//
// spec: SPO-Xmail-OUT-010, SPO-Xmail-SEC-010
func (r *partyRun) deskView(ctx context.Context, l *liveDesk, sh *Shared) (uidesk.View, error) {
	now := r.env.Clock.Now()
	v := uidesk.View{Linked: l.link != nil, Self: l.self, State: l.place(), At: now}
	names, err := r.peerNames(ctx)
	if err != nil {
		return v, err
	}
	routes, err := r.routes(ctx)
	if err != nil {
		return v, err
	}
	if v.Peers, err = r.deskPeers(ctx, l, sh, routes, now); err != nil {
		return v, err
	}
	es, err := r.entries(ctx)
	if err != nil {
		return v, err
	}
	items, err := r.node().Outbox().Look(ctx)
	if err != nil {
		return v, err
	}
	if v.Inbox, err = r.deskInbox(ctx, l, names, es); err != nil {
		return v, err
	}
	v.Outbox = r.deskOutbox(ctx, items, names, routes, now)
	l.noteRequests(names, v.Inbox, items)
	v.Msgs = deskMsgs(es, items, v.Outbox, now, r.waitingRequests(ctx))
	if n := len(v.Inbox) - maxDeskLines; n > 0 {
		v.Inbox, v.InboxMore = v.Inbox[:maxDeskLines], n
	}
	if n := len(v.Outbox) - maxDeskLines; n > 0 {
		v.Outbox, v.OutboxMore = v.Outbox[:maxDeskLines], n
	}
	v.Signing = r.deskSigning(ctx)
	v.Glance = l.glance(ctx, sh, now) // status.go: read again only after a command had the handle
	return v, nil
}

// deskMsgs are the conversations: what arrived from a peer and what was queued
// for one, in the order it happened.
//
// spec: SPO-Xmail-OUT-012
func deskMsgs(es []mail.Entry, items []multisig.OutItem, out []uidesk.Out, now time.Time, waiting map[party.MessageID]bool) []uidesk.Msg {
	var all []uidesk.Msg
	for _, e := range es {
		id := hex.EncodeToString(e.ID[:])
		m := uidesk.Msg{ID: id, Peer: hex.EncodeToString(e.From[:]), At: e.ReceivedAt, Unread: !e.Read}
		if e.Type == party.TypeNote {
			m.Text = cleanLines(e.Text)
		} else {
			m.Title = typeText(e.Type) + ": " + cut(arrived(e, waiting), 200)
		}
		if !e.Read {
			m.Read = command([]string{"inbox", "read"}, id)
		}
		all = append(all, m)
	}
	lines := map[string]uidesk.Out{}
	for _, o := range out {
		lines[o.ID] = o
	}
	for _, it := range items {
		o := lines[it.ID]
		m := uidesk.Msg{ID: it.ID, Peer: it.To, Mine: true, At: time.Unix(it.QueuedAt, 0), Title: itemTypeText(it), Status: o.Status, State: shortState(it, now)}
		if it.Text != "" {
			m.Text, m.Title = cleanLines(it.Text), ""
		} else if party.Type(it.Type) == party.TypeNote {
			m.Title = "a message (its text was not kept)"
		}
		if o.Waiting {
			m.Retry = o.Retry
		}
		all = append(all, m)
	}
	slices.SortStableFunc(all, func(a, b uidesk.Msg) int { return a.At.Compare(b.At) })
	count := map[string]int{}
	for _, m := range all {
		count[m.Peer]++
	}
	return slices.DeleteFunc(all, func(m uidesk.Msg) bool {
		count[m.Peer]--
		return count[m.Peer] >= maxThread
	})
}

// cleanLines is a text of several lines with everything a terminal acts on shown
// as an escape.
func cleanLines(s string) string {
	ls := strings.Split(s, "\n")
	for i, l := range ls {
		ls[i] = safePlain(strings.ReplaceAll(l, "\t", "    "))
	}
	return strings.Join(ls, "\n")
}

func shortState(it multisig.OutItem, now time.Time) string {
	switch it.State(now) {
	case mail.Delivered:
		return uidesk.StateDelivered
	case mail.Expired:
		return uidesk.StateExpired
	case mail.Declined:
		return uidesk.StateDeclined
	case mail.Withdrawn:
		return uidesk.StateWithdrawn
	case mail.Written:
		return uidesk.StateFile
	case mail.Sent:
		return uidesk.StateSent
	}
	if !it.Mail(now).HeldAt.IsZero() {
		return uidesk.StateHeld
	}
	return uidesk.StateWaiting
}

// place says where the open workspace is and what may be done with it.
func (l *liveDesk) place() string {
	where, how := "on this computer", "open for writing"
	if p := l.r.a.place; p != nil {
		if _, here := p.OnThisComputer(); !here {
			where, how = "at "+safePlain(p.String()), "held for writing"
			if l.r.a.sharing {
				how = "open for writing" // in turns with every other computer
			}
		}
	}
	if l.readOnly {
		how = "read-only"
	}
	return how + ", sealed " + where // the short part first: a header may be cut
}

func (r *partyRun) deskPeers(ctx context.Context, l *liveDesk, sh *Shared, routes map[party.Fingerprint]mail.Route, now time.Time) ([]uidesk.Peer, error) {
	pv, err := r.peerView(ctx, false, "")
	if err != nil {
		return nil, err
	}
	var ps []party.Party
	if err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		var err error
		ps, err = r.kit().Registry.List(rd)
		return err
	}); err != nil {
		return nil, err
	}
	up := map[party.Fingerprint]bool{}
	if l.link != nil {
		for _, p := range l.link.Presence().Peers {
			up[p.Party] = p.State.Online
		}
	}
	reach := map[party.Fingerprint]peerport.RosterPeer{}
	if svc, err := r.linkService(); err == nil {
		if ro, err := svc.Roster(ctx); err == nil {
			for _, p := range ro.Peers {
				reach[p.Party] = p
			}
		}
	}
	var out []uidesk.Peer
	for _, p := range ps {
		if !p.Active() {
			continue
		}
		x := uidesk.Peer{ID: hex.EncodeToString(p.Fingerprint[:]), Name: safePlain(p.Name), Online: up[p.Fingerprint],
			LastSeen: routes[p.Fingerprint].LastOnline, Fingerprint: p.Fingerprint.String(),
			Show: command([]string{"party", "show"}, p.Name), Lookup: command([]string{"party", "show"}, p.Name), Write: command([]string{"message"}, p.Name)}
		x.Lookup.Flags = []string{"--handles=true"} // Show asks nobody
		if cards := r.a.d.Cards; cards != nil {
			face := peerFace(p)
			x.Card = func(width int) (image.Image, error) { return cards.Show(face, width) }
		}
		x.Challenge, x.Revoke = command([]string{"party", "challenge"}, p.Name), command([]string{"party", "revoke"}, p.Name)
		if l.link == nil {
			x.Online = routes[p.Fingerprint].OnlineNow(now)
		}
		rp, linkable := reach[p.Fingerprint]
		switch {
		case !linkable:
			x.Reach = "no peer link: their identity has no node key (they: spo party rotate --tailcat)"
		case rp.Dial == (party.NodeKey{}) && !rp.HasAddress:
			x.Reach = "cannot be reached: exchange link cards (party card export, party card import)"
		case rp.Dial == (party.NodeKey{}):
			x.Reach = "you can call them, they cannot call you: exchange link cards"
		}
		x.Proof, x.Wallet = pv.standing(p)
		if addr, why := pv.provenAddress(p); why == "" {
			x.Handle = sh.handle(p.Fingerprint, addressText(addr))
		}
		out = append(out, x)
	}
	return out, nil
}

// standing is the proof of a peer's wallet in one line, and the wallet's type.
func (v peerView) standing(p party.Party) (proof, wallet string) {
	b := p.Proof
	if f, ok := v.fresh[p.Fingerprint]; ok {
		at := ", checked " + mail.Clock(f.At)
		switch {
		case f.Damaged != "":
			return "the stored answer no longer verifies: it proves nothing", "not known"
		case !f.Revoked.IsZero():
			return "REVOKED by " + withdrawer(f.RevokedByDevice) + ": it proves nothing now", f.Assessment.TypeText()
		}
		return f.Assessment.StandingText() + at, f.Assessment.TypeText()
	}
	if b == nil {
		return "not proven", "not known"
	}
	wallet = peerproof.KeyTypeText(party.ClaimNone)
	by, gone := v.revoked(p)
	switch {
	case b.Unverified != "":
		return "the recorded binding could not be verified here: it proves nothing", "not known"
	case gone:
		return "REVOKED by " + withdrawer(by.ByDevice) + ": it proves nothing now", wallet
	case v.now.Unix() > b.Until:
		return "the binding has ended: it proves nothing now; " + v.renewText(p), wallet
	}
	proof = "proven: the key signed for this device, until " + mail.Clock(time.Unix(b.Until, 0))
	if days, soon := v.ending(p); soon {
		proof = "ENDS " + strings.ToUpper(endsIn(days)) + ": " + proof + "; " + v.renewText(p)
	}
	return proof, wallet
}

func command(path []string, args ...string) *uidesk.Command {
	return &uidesk.Command{Path: path, Args: args}
}

func (r *partyRun) deskInbox(ctx context.Context, l *liveDesk, names map[party.Fingerprint]string, es []mail.Entry) ([]uidesk.Item, error) {
	var out []uidesk.Item
	node := r.node()
	reqs, err := multisig.Signer{Node: node}.Pending(ctx)
	if err != nil {
		return nil, err
	}
	listed := map[party.MessageID]bool{}
	for _, q := range reqs {
		listed[q.ID] = true
		id := hex.EncodeToString(q.ID[:]) // all of it: what is decided is what was shown
		with := func(what string, flags []string) *uidesk.Command {
			c := command([]string{"party", what}, id)
			c.Flags = flags
			return c
		}
		title := fmt.Sprintf("signing request %.4x for a %s key", q.ID[:], q.Role)
		if q.Unchecked {
			title += ", " + uncheckedText
		}
		out = append(out, uidesk.Item{ID: "request " + id, Kind: uidesk.Request, Peer: safePlain(q.From), Until: q.Expires, Slot: q.TTL, Unread: true,
			Title: title,
			Open:  *with("review", l.flags), Approve: with("approve", l.flags), Refuse: with("refuse", nil)})
	}
	rots, err := node.PendingRotations(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range rots {
		out = append(out, uidesk.Item{ID: "identity " + p.Name, Kind: uidesk.Decide, Peer: safePlain(p.Name), Until: p.Expires, Unread: true, Form: true,
			Title: "has a new identity: compare it with them, then accept or reject it", Open: *command([]string{"party", "rotation", "accept"}, p.Name)})
	}
	asks, err := node.ProofRequests(ctx)
	if err != nil {
		return nil, err
	}
	var prove []string
	if len(asks) > 0 {
		prove = r.proveArgs(ctx)
	}
	for _, q := range asks {
		open := command([]string{"party", "prove"}, q.Name)
		open.Flags = prove // the form opens with the bound wallet; nothing runs by itself
		out = append(out, uidesk.Item{ID: "question " + q.Name, Kind: uidesk.Decide, Peer: safePlain(q.Name), Until: time.Unix(q.Challenge.Until, 0), Unread: true, Form: true,
			Title: "asks you to prove your wallet", Open: *open})
	}
	offers, err := node.ProofOffers(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range offers {
		out = append(out, uidesk.Item{ID: "proof " + o.Name, Kind: uidesk.Decide, Peer: safePlain(o.Name), Until: o.Until, Unread: true, Form: true,
			Title: "offers a newer wallet proof", Open: *command([]string{"party", "proof", "accept"}, o.Name)})
	}
	wants, err := r.renewalsWanted(ctx)
	if err != nil {
		return nil, err
	}
	for _, q := range wants {
		out = append(out, uidesk.Item{ID: "renewal " + q.Name, Kind: uidesk.Decide, Peer: safePlain(q.Name), Until: q.RunsOut, Unread: true, Form: true,
			Title: "asks for a newer wallet proof of this device: " + q.text, Open: *command(q.path, q.args...)})
	}
	es = slices.Clone(es)
	slices.Reverse(es) // the newest first
	slices.SortStableFunc(es, func(a, b mail.Entry) int {
		switch {
		case a.Read == b.Read:
			return 0
		case !a.Read:
			return -1
		}
		return 1
	})
	finish := r.finishSteps(ctx)
	for _, e := range es {
		if listed[e.ID] { // the request itself is above
			continue
		}
		id := hex.EncodeToString(e.ID[:])
		x := uidesk.Item{ID: id, Kind: uidesk.Other, Peer: peerName(names, e.From), At: e.ReceivedAt, Unread: !e.Read,
			Title: typeText(e.Type) + ": " + cut(arrived(e, listed), 200), Open: *command([]string{"inbox", "read"}, id), Delete: command([]string{"inbox", "delete"}, id)}
		if step := finish[e.From]; step != "" && e.Type == party.TypeSigningResponse {
			x.Title += "; " + step
		}
		if e.Type == party.TypeNote {
			x.Kind, x.Title = uidesk.Note, preview(e.Text)
			if n := names[e.From]; n != "" {
				x.Reply = command([]string{"message"}, n)
			}
		}
		out = append(out, x)
	}
	return out, nil
}

func (r *partyRun) deskOutbox(ctx context.Context, all []multisig.OutItem, names map[party.Fingerprint]string, routes map[party.Fingerprint]mail.Route, now time.Time) []uidesk.Out {
	items := slices.Clone(all)
	slices.Reverse(items)
	hints := r.unaccepted(ctx)
	for fp, name := range r.withoutCard(ctx) {
		if hints[fp] == "" {
			hints[fp] = "no link card of " + name + " yet: your devices cannot connect"
		}
	}
	var waiting, done []uidesk.Out
	for _, it := range items {
		x := uidesk.Out{ID: it.ID, Peer: peerName(names, fpHex(it.To)), What: itemTypeText(it),
			Waiting: !it.State(now).Done(), Status: offlineStatus(itemStatus(it, names, routes, now), peerName(names, fpHex(it.To)), hints[fpHex(it.To)]), Retry: command([]string{"outbox", "retry"}, it.ID), Remove: command([]string{"outbox", "remove"}, it.ID)}
		if it.QueuedAt != 0 {
			x.At = time.Unix(it.QueuedAt, 0)
		}
		if rf := it.Refused; rf != nil && x.Waiting {
			x.Status += fmt.Sprintf(" (REFUSED by a %s transport at %s: %s)", rf.Via, mail.Clock(time.Unix(rf.At, 0)), safeText(cut(rf.Reason, 200)))
		}
		if x.Waiting {
			x.Until, x.Slot = time.Unix(it.Expires, 0), it.TTL
			waiting = append(waiting, x)
		} else {
			done = append(done, x)
		}
	}
	return append(waiting, done...)
}

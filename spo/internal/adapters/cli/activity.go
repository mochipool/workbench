package cli

import (
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// What the operators of a session are doing, for each other's screens. This side
// decides who hears what: the screen names a request, and the session looks up whose
// it is. What a peer says about anything but a request this device sent to that very
// peer is dropped. Nothing of it is stored or logged.
//
// spec: SPO-Xpeerlink-SEC-214, SPO-Xmail-SEC-724

// activityOn reports that the operator turned it on.
func (r *partyRun) activityOn() bool {
	t := r.o.Config.TUI
	return t != nil && t.Activity == "on"
}

// noteRequests keeps which requests are between this device and which peer.
func (l *liveDesk) noteRequests(names map[party.Fingerprint]string, inbox []uidesk.Item, items []multisig.OutItem) {
	byName := map[string]party.Fingerprint{}
	for fp, n := range names {
		n = safePlain(n)
		if _, two := byName[n]; two { // nobody hears what could be for either
			fp = party.Fingerprint{}
		}
		byName[n] = fp
	}
	theirs, ours := map[party.MessageID]party.Fingerprint{}, map[party.MessageID]party.Fingerprint{}
	for _, it := range inbox {
		id, ok := messageID(strings.TrimPrefix(it.ID, "request "))
		if from, known := byName[it.Peer]; ok && known && from != (party.Fingerprint{}) && it.Kind == uidesk.Request {
			theirs[id] = from
		}
	}
	for _, it := range items {
		id, ok := messageID(it.ID)
		if to := fpHex(it.To); ok && party.Type(it.Type) == party.TypeSigningRequest {
			ours[id] = to
		}
	}
	l.reqMu.Lock()
	l.theirs, l.ours = theirs, ours
	l.reqMu.Unlock()
}

func messageID(s string) (id party.MessageID, ok bool) {
	b, err := hex.DecodeString(s)
	return id, err == nil && copy(id[:], b) == len(id) && len(b) == len(id)
}

func (l *liveDesk) activities() (peerport.ActivityLink, bool) {
	al, ok := l.link.(peerport.ActivityLink)
	return al, ok && l.r.activityOn()
}

var doings = map[string]peerlink.Doing{uidesk.DoingNothing: peerlink.Nothing, uidesk.DoingWriting: peerlink.Writing,
	uidesk.DoingReading: peerlink.Reading, uidesk.DoingSigning: peerlink.Signing}

// tell passes one activity to the one peer it concerns, or to nobody.
func (l *liveDesk) tell(d uidesk.Doing) {
	al, ok := l.activities()
	what, known := doings[d.What]
	if !ok || !known {
		return
	}
	a := peerlink.Activity{Doing: what}
	to := fpHex(d.Peer)
	if d.Request != "" {
		id, ok := messageID(d.Request)
		l.reqMu.Lock()
		from, theirs := l.theirs[id]
		l.reqMu.Unlock()
		if !ok || !theirs {
			return
		}
		to = from
		if what == peerlink.Reading || what == peerlink.Signing {
			a.About = id
		}
	}
	al.Tell(to, a)
}

// doing is what the peers say, as far as it is about something they have from here.
func (l *liveDesk) doing(now time.Time) []uidesk.Doing {
	al, ok := l.activities()
	if !ok {
		return nil
	}
	var out []uidesk.Doing
	for fp, s := range al.Told() {
		if !s.Fresh(now) {
			continue
		}
		d := uidesk.Doing{Peer: hex.EncodeToString(fp[:])}
		for w, x := range doings {
			if x == s.Doing {
				d.What = w
			}
		}
		if s.About != [16]byte{} {
			id := party.MessageID(s.About)
			l.reqMu.Lock()
			to, asked := l.ours[id]
			l.reqMu.Unlock()
			if !asked || to != fp {
				continue
			}
			d.Request = hex.EncodeToString(id[:])
		}
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b uidesk.Doing) int { return strings.Compare(a.Peer, b.Peer) })
	return out
}

var _ uidesk.Live = (*Shared)(nil)

// Tell implements uidesk.Live.
func (s *Shared) Tell(d uidesk.Doing) {
	_ = s.use(func(l *liveDesk) error { l.tell(d); return nil }) // nothing open: nobody to tell
}

// Doing implements uidesk.Live.
func (s *Shared) Doing() (out []uidesk.Doing) {
	_ = s.use(func(l *liveDesk) error { out = l.doing(time.Now()); return nil })
	return out
}

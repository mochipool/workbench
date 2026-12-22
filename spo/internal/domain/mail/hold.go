package mail

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// A holder peer keeps one party's sealed envelope for another that is away
// (ADR 0017). Three operators must have agreed: the two parties of the pair and
// the holder. This file is what one of the three devices knows of that.

// Limits of a holder, all checked before anything is stored.
const (
	MaxHeldPerSender      = 32
	MaxHeldBytesPerSender = 1 << 20
	MaxHeldPerRecipient   = 64
	MaxHeld               = 128
	MaxHeldBytes          = 4 << 20
	// MaxHoldGrants bounds the grants of one device; every party's terms then fit
	// in a message.
	MaxHoldGrants = party.MaxHoldPeers
	// HoldAskAgain is when an item is given to a holder again that did not say it
	// holds it.
	HoldAskAgain = time.Hour
	// HoldAfter is how long a recipient is not connected before its mail is given
	// to a holder.
	HoldAfter = 15 * time.Second
	// HoldTermsTTL and HoldTermsRefresh: terms wait for their recipient that long,
	// and are said again after that long, so that lost ones are replaced.
	HoldTermsTTL     = party.MaxLifetime
	HoldTermsRefresh = 20 * 24 * time.Hour
	// HoldReceiptTTL and HoldAnswerTTL are how long those wait in the outbox.
	HoldReceiptTTL = 7 * 24 * time.Hour
	HoldAnswerTTL  = 24 * time.Hour
)

var (
	// ErrHoldNotAllowed: an operator of the three has not agreed.
	ErrHoldNotAllowed = errors.New("not every one of the three operators allowed this device to hold mail between those two parties")
	// ErrHolderNotAllowed: this device's operator did not allow that holder.
	ErrHolderNotAllowed = errors.New("this device does not take mail of that party from that holder (spo party hold allow)")
	// ErrHoldFull: the holder has no room, in all or in the share of a recipient.
	ErrHoldFull = errors.New("no room to hold more")
	// ErrHoldTime: an envelope to hold whose time has run out.
	ErrHoldTime = errors.New("the time of the envelope to hold has run out")
	// ErrHoldGrant: a grant that makes no sense.
	ErrHoldGrant = errors.New("a holder and the two parties it holds for must be three different devices")
	// ErrHoldGrants: too many grants.
	ErrHoldGrants = fmt.Errorf("at most %d hold grants", MaxHoldGrants)
	// ErrNoHoldGrant: there is no such grant to end.
	ErrNoHoldGrant = errors.New("there is no such hold grant")
)

// CanCarry reports whether a message of type t may go through a holder. It is a
// list of what may, so a new type is not carried until it is added here. Never:
// anything that changes whom a device trusts or how it is reached, and the
// messages of the holding itself but the receipt, so that an envelope passes one
// holder at most. That an item is not for a pool cold key is a separate check.
//
// spec: SPO-Xmail-SEC-007
func CanCarry(t party.Type) bool {
	switch t {
	case party.TypeSigningRequest, party.TypeSigningResponse, party.TypeSigningRefusal, party.TypeCollectionClosed,
		party.TypeNote, party.TypeProofChallenge, party.TypeProofAnswer, party.TypeWalletBinding, party.TypeWalletRevoke,
		party.TypeDeviceRevoke, party.TypeProofRenewal,
		party.TypeHoldReceipt:
		return true
	}
	return false
}

// Housekeeping reports a message that this program sends by itself for the
// holding. It is not kept in the outbox once it is done.
func Housekeeping(t party.Type) bool {
	return t == party.TypeHoldTerms || t == party.TypeHoldAnswer || t == party.TypeHoldReceipt
}

// HoldGrant is one operator's yes: Keeper may hold the mail between One and
// Other, in both directions. Make it with NewHoldGrant, which orders the two.
// The field is not named Holder: under internal/app that word is the removed one
// for where a key sits (ADR 0010 decision 3).
type HoldGrant struct{ Keeper, One, Other party.Fingerprint }

// NewHoldGrant refuses anything but three different parties.
func NewHoldGrant(holder, a, b party.Fingerprint) (HoldGrant, error) {
	zero := party.Fingerprint{}
	if holder == a || holder == b || a == b || holder == zero || a == zero || b == zero {
		return HoldGrant{}, ErrHoldGrant
	}
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	return HoldGrant{Keeper: holder, One: a, Other: b}, nil
}

// PeerTo is the party of the pair that p is not; ok is false when p is neither.
func (g HoldGrant) PeerTo(p party.Fingerprint) (other party.Fingerprint, ok bool) {
	switch p {
	case g.One:
		return g.Other, true
	case g.Other:
		return g.One, true
	}
	return other, false
}

func (g HoldGrant) names(p party.Fingerprint) bool {
	return g.Keeper == p || g.One == p || g.Other == p
}

// SaidTerms is what this device last told a peer, and when.
type SaidTerms struct {
	Terms party.HoldTerms
	At    time.Time
}

// HoldBook is what one device knows about holding: the grants of its own
// operator, which are the ones with this device as the holder or in the pair,
// and what each peer last said.
type HoldBook struct {
	Self   party.Fingerprint
	Grants []HoldGrant
	Heard  map[party.Fingerprint]party.HoldTerms
	Said   map[party.Fingerprint]SaidTerms
}

// Has reports that this device's operator gave the grant.
func (b HoldBook) Has(holder, one, other party.Fingerprint) bool {
	g, err := NewHoldGrant(holder, one, other)
	return err == nil && slices.Contains(b.Grants, g)
}

// Add gives a grant. added is false when it was there.
func (b *HoldBook) Add(g HoldGrant) (added bool, err error) {
	if !g.names(b.Self) {
		return false, ErrHoldGrant
	}
	if slices.Contains(b.Grants, g) {
		return false, nil
	}
	if len(b.Grants) >= MaxHoldGrants {
		return false, ErrHoldGrants
	}
	b.Grants = append(b.Grants, g)
	return true, nil
}

// End takes a grant back.
func (b *HoldBook) End(g HoldGrant) error {
	i := slices.Index(b.Grants, g)
	if i < 0 {
		return ErrNoHoldGrant
	}
	b.Grants = slices.Delete(b.Grants, i, i+1)
	return nil
}

// Keep drops everything about a party that keep does not name: one that was
// revoked, or whose identity was replaced. self is this device's identity now; when
// it changed, nothing given or said under the old one stands.
//
// spec: SPO-Xmail-INV-022
func (b *HoldBook) Keep(self party.Fingerprint, keep func(party.Fingerprint) bool) (changed bool) {
	if b.Self != self {
		changed = b.Self != (party.Fingerprint{})
		*b = HoldBook{Self: self}
	}
	n := len(b.Grants)
	b.Grants = slices.DeleteFunc(b.Grants, func(g HoldGrant) bool {
		return slices.ContainsFunc([]party.Fingerprint{g.Keeper, g.One, g.Other}, func(p party.Fingerprint) bool { return p != self && !keep(p) })
	})
	changed = changed || len(b.Grants) != n
	for fp := range b.Heard {
		if !keep(fp) {
			delete(b.Heard, fp)
			changed = true
		}
	}
	for fp := range b.Said {
		if !keep(fp) {
			delete(b.Said, fp)
			changed = true
		}
	}
	return changed
}

// Hear records what a peer said, unless something newer was heard.
func (b *HoldBook) Hear(from party.Fingerprint, t party.HoldTerms) (taken bool) {
	if old, ok := b.Heard[from]; ok && t.Serial <= old.Serial {
		return false
	}
	if b.Heard == nil {
		b.Heard = map[party.Fingerprint]party.HoldTerms{}
	}
	b.Heard[from] = t
	return true
}

// MayGive reports whether this device may give an envelope for to into the hands
// of holder: its operator allowed it, and the holder's last word is that it holds
// for that party.
//
// spec: SPO-Xmail-SEC-006
func (b HoldBook) MayGive(holder, to party.Fingerprint) bool {
	return b.Has(holder, b.Self, to) && slices.Contains(b.Heard[holder].Holds, to)
}

// MayTake reports whether this device takes an envelope of from out of the hands
// of holder.
//
// spec: SPO-Xmail-SEC-006
func (b HoldBook) MayTake(holder, from party.Fingerprint) bool { return b.Has(holder, b.Self, from) }

// Missing lists who has not agreed that this device holds between a and c: this
// device's operator (Self), a or c. None: it may hold.
//
// spec: SPO-Xmail-SEC-006
func (b HoldBook) Missing(a, c party.Fingerprint) (out []party.Fingerprint) {
	if !b.Has(b.Self, a, c) {
		out = append(out, b.Self)
	}
	if !slices.Contains(b.Heard[a].May, c) {
		out = append(out, a)
	}
	if !slices.Contains(b.Heard[c].May, a) {
		out = append(out, c)
	}
	return out
}

// MayHold reports whether this device may hold between a and c.
func (b HoldBook) MayHold(a, c party.Fingerprint) bool { return len(b.Missing(a, c)) == 0 }

// Recipients is how many parties this device may hold mail of from for, 1 at least.
func (b HoldBook) Recipients(from party.Fingerprint) int {
	n := 0
	for _, g := range b.Grants {
		if other, ok := g.PeerTo(from); ok && g.Keeper == b.Self && b.MayHold(from, other) {
			n++
		}
	}
	return max(n, 1)
}

// TermsFor is what this device has to say to peer now, without a serial. It names
// a party to peer as held for only when all three agreed, so it tells nobody of a
// party that they did not name first.
//
// spec: SPO-Xmail-IF-040
func (b HoldBook) TermsFor(peer party.Fingerprint) party.HoldTerms {
	var t party.HoldTerms
	for _, g := range b.Grants {
		if g.Keeper == peer {
			if other, ok := g.PeerTo(b.Self); ok {
				t.May = append(t.May, other)
			}
		} else if other, ok := g.PeerTo(peer); ok && g.Keeper == b.Self && b.MayHold(peer, other) {
			t.Holds = append(t.Holds, other)
		}
	}
	for _, l := range [][]party.Fingerprint{t.May, t.Holds} {
		slices.SortFunc(l, func(x, y party.Fingerprint) int { return bytes.Compare(x[:], y[:]) })
	}
	return t
}

// ToSay is the terms to send peer now, if any: what changed since the last ones,
// or the same once more after HoldTermsRefresh. A peer that was never told
// anything is not told that there is nothing. It records them as said.
//
// spec: SPO-Xmail-IF-040
func (b *HoldBook) ToSay(peer party.Fingerprint, now time.Time) (party.HoldTerms, bool) {
	t := b.TermsFor(peer)
	old, said := b.Said[peer]
	empty := len(t.May) == 0 && len(t.Holds) == 0
	same := slices.Equal(t.May, old.Terms.May) && slices.Equal(t.Holds, old.Terms.Holds)
	if same && (empty || now.Sub(old.At) < HoldTermsRefresh) {
		return t, false
	}
	t.Serial = max(uint64(max(now.Unix(), 0)), old.Terms.Serial+1)
	if !said && b.Said == nil {
		b.Said = map[party.Fingerprint]SaidTerms{}
	}
	b.Said[peer] = SaidTerms{Terms: t, At: now}
	return t, true
}

// HeldItem is one sealed envelope that this device keeps for another party. It is
// all that a holder knows of it.
//
// spec: SPO-Xmail-SEC-008
type HeldItem struct {
	ID       string // of the record; it means nothing to the two parties
	Hash     [32]byte
	From, To party.Fingerprint
	Size     int
	Since    time.Time
	Until    time.Time
}

// HoldJob is one thing to do for a holder peer now, over a connection to Send:
// give it Item for Party, who is away, or hand it Held, which Party gave to this
// device.
type HoldJob struct {
	Send  party.Fingerprint
	Party party.Fingerprint
	Give  bool
	Item  OutItem
	Held  HeldItem
}

// Hold is the holder's decision on an envelope of a pair it may hold for: until
// when it keeps it, never longer than the sender asks and never longer than any
// message lives, or why not. recipients is for how many parties the sender may have
// mail held here (HoldBook.Recipients): the room of the sender is shared out among
// them, so that one that takes nothing leaves the others theirs. The receipts that
// the sender's device sends by itself count too, and it is the recipient that makes
// those. An envelope for a party with nothing held is not refused for its size.
//
// spec: SPO-Xmail-INV-020, SPO-Xmail-INV-021, SPO-Xmail-INV-026
func Hold(held []HeldItem, n HeldItem, recipients int, now time.Time) (HeldItem, error) {
	if !n.Until.After(now) {
		return n, ErrHoldTime
	}
	if last := now.Add(party.MaxLifetime); n.Until.After(last) {
		n.Until = last
	}
	n.Since = now
	items, size, fromItems, fromSize, toItems, pairItems, pairSize := 1, n.Size, 1, n.Size, 1, 1, n.Size
	for _, h := range held {
		items, size = items+1, size+h.Size
		if h.From == n.From {
			fromItems, fromSize = fromItems+1, fromSize+h.Size
		}
		if h.To == n.To {
			toItems++
		}
		if h.From == n.From && h.To == n.To {
			pairItems, pairSize = pairItems+1, pairSize+h.Size
		}
	}
	share := max(recipients, 1)
	if pairItems > max(MaxHeldPerSender/share, 1) || (pairItems > 1 && pairSize > MaxHeldBytesPerSender/share) {
		return n, ErrHoldFull
	}
	if items > MaxHeld || size > MaxHeldBytes || fromItems > MaxHeldPerSender || fromSize > MaxHeldBytesPerSender || toItems > MaxHeldPerRecipient {
		return n, ErrHoldFull
	}
	return n, nil
}

package mail

import (
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

func fpr(b byte) (f party.Fingerprint) { f[0] = b; return f }

// spec: SPO-Xmail-SEC-007
func TestCanCarryIsAList(t *testing.T) {
	may := map[party.Type]bool{party.TypeSigningRequest: true, party.TypeSigningResponse: true, party.TypeSigningRefusal: true, party.TypeCollectionClosed: true,
		party.TypeNote: true, party.TypeProofChallenge: true, party.TypeProofAnswer: true, party.TypeWalletBinding: true, party.TypeWalletRevoke: true,
		party.TypeDeviceRevoke: true, party.TypeProofRenewal: true, party.TypeHoldReceipt: true}
	for _, ty := range party.Types() {
		if CanCarry(ty) != may[ty] {
			t.Errorf("%s: %v", ty, CanCarry(ty))
		}
	}
	if CanCarry("something new") {
		t.Error("an unknown type is carried")
	}
}

// Each of the three yeses is needed, and a holder names a party to another only
// when it has all three.
//
// spec: SPO-Xmail-SEC-006, SPO-Xmail-IF-040
func TestHoldBookNeedsThreeYeses(t *testing.T) {
	a, b, c := fpr(1), fpr(2), fpr(3)
	now := time.Unix(1_800_000_000, 0)
	g, err := NewHoldGrant(b, c, a)
	if err != nil || g.One != a || g.Other != c {
		t.Fatal(g, err)
	}
	for _, bad := range [][3]party.Fingerprint{{a, a, b}, {a, b, a}, {a, b, b}, {{}, a, b}} {
		if _, err := NewHoldGrant(bad[0], bad[1], bad[2]); !errors.Is(err, ErrHoldGrant) {
			t.Error(bad, err)
		}
	}
	book := HoldBook{Self: b}
	if other, _ := NewHoldGrant(fpr(9), a, c); true {
		if _, err := book.Add(other); !errors.Is(err, ErrHoldGrant) {
			t.Error("a grant that does not concern this device", err)
		}
	}
	if _, say := book.ToSay(a, now); say {
		t.Error("a peer is told that there is nothing")
	}
	if added, err := book.Add(g); !added || err != nil {
		t.Fatal(added, err)
	}
	book.Hear(a, party.HoldTerms{Serial: 5, May: []party.Fingerprint{c}})
	if book.MayHold(a, c) || len(book.TermsFor(a).Holds) != 0 {
		t.Error("held before the third agreed")
	}
	book.Hear(c, party.HoldTerms{Serial: 5, May: []party.Fingerprint{a}})
	if !book.MayHold(a, c) || !book.MayHold(c, a) {
		t.Error("not held though all agreed")
	}
	first, say := book.ToSay(a, now)
	if !say || len(first.Holds) != 1 || first.Holds[0] != c {
		t.Fatal(first, say)
	}
	if _, again := book.ToSay(a, now.Add(time.Hour)); again {
		t.Error("said twice")
	}
	if re, again := book.ToSay(a, now.Add(HoldTermsRefresh)); !again || re.Serial <= first.Serial {
		t.Error("not said again")
	}
	if book.Hear(c, party.HoldTerms{Serial: 5}) || book.Hear(c, party.HoldTerms{Serial: 4}) || !book.MayHold(a, c) {
		t.Error("an older word counted")
	}
	if !book.Hear(c, party.HoldTerms{Serial: 6}) || book.MayHold(a, c) {
		t.Error("taken back, and still held")
	}
	// the end is said, also when the clock went back
	if end, say := book.ToSay(a, now.Add(-time.Hour)); !say || len(end.Holds) != 0 || end.Serial <= first.Serial {
		t.Error(end, say)
	}
	if err := book.End(g); err != nil {
		t.Error(err)
	}
	if err := book.End(g); !errors.Is(err, ErrNoHoldGrant) {
		t.Error(err)
	}
}

// spec: SPO-Xmail-INV-022
func TestHoldBookKeep(t *testing.T) {
	a, b, c := fpr(1), fpr(2), fpr(3)
	g, _ := NewHoldGrant(b, a, c)
	mk := func() HoldBook {
		return HoldBook{Self: a, Grants: []HoldGrant{g}, Heard: map[party.Fingerprint]party.HoldTerms{b: {Serial: 1, Holds: []party.Fingerprint{c}}}}
	}
	all := func(party.Fingerprint) bool { return true }
	x := mk()
	if x.Keep(a, all) || !x.MayGive(b, c) || !x.MayTake(b, c) {
		t.Error("changed without a reason")
	}
	for _, gone := range []party.Fingerprint{b, c} {
		x = mk()
		if !x.Keep(a, func(p party.Fingerprint) bool { return p != gone }) || x.MayGive(b, c) || x.MayTake(b, c) {
			t.Errorf("%v is gone and its grant stands", gone[0])
		}
	}
	x = mk()
	if !x.Keep(fpr(7), all) || len(x.Grants) != 0 || x.Self != fpr(7) {
		t.Error("a new identity of this device keeps the grants")
	}
}

// spec: SPO-Xmail-INV-020, SPO-Xmail-INV-021, SPO-Xmail-INV-026
func TestHoldLimits(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	item := func(from, to byte, size int) HeldItem {
		return HeldItem{From: fpr(from), To: fpr(to), Size: size, Until: now.Add(time.Hour)}
	}
	many := func(n int, f func(i int) HeldItem) (l []HeldItem) {
		for i := range n {
			l = append(l, f(i))
		}
		return l
	}
	for name, c := range map[string]struct {
		held       []HeldItem
		n          HeldItem
		ok         bool
		recipients int
	}{
		"the last of a sender": {many(MaxHeldPerSender-1, func(int) HeldItem { return item(1, 2, 1) }), item(1, 2, 1), true, 1},
		"over for a sender":    {many(MaxHeldPerSender, func(int) HeldItem { return item(1, 2, 1) }), item(1, 3, 1), false, 1},
		"bytes of a sender":    {[]HeldItem{item(1, 2, MaxHeldBytesPerSender)}, item(1, 2, 1), false, 1},
		"over for a recipient": {many(MaxHeldPerRecipient, func(i int) HeldItem { return item(byte(10+i), 2, 1) }), item(1, 2, 1), false, 1},
		"over in all":          {many(MaxHeld, func(i int) HeldItem { return item(byte(10+i%100), byte(120+i%100), 1) }), item(1, 2, 1), false, 1},
		"the last of a share":  {many(MaxHeldPerSender/4-1, func(int) HeldItem { return item(1, 2, 1) }), item(1, 2, 1), true, 4},
		"over a share":         {many(MaxHeldPerSender/4, func(int) HeldItem { return item(1, 2, 1) }), item(1, 2, 1), false, 4},
		"another's share":      {many(MaxHeldPerSender/4, func(int) HeldItem { return item(1, 2, 1) }), item(1, 3, 1), true, 4},
		"bytes of a share":     {[]HeldItem{item(1, 2, MaxHeldBytesPerSender/4)}, item(1, 2, 1), false, 4},
		"bytes of another's":   {[]HeldItem{item(1, 2, MaxHeldBytesPerSender/4)}, item(1, 3, 1), true, 4},
		"a large first one":    {nil, item(1, 2, party.MaxHeldEnvelopeBytes), true, 64},
		"one each at least":    {nil, item(1, 2, 1), true, 64},
		"bytes in all":         {many(4, func(i int) HeldItem { return item(byte(10+i), 3, 1<<20) }), item(1, 2, 1), false, 1},
	} {
		if got, err := Hold(c.held, c.n, max(c.recipients, 1), now); (err == nil) != c.ok || (!c.ok && !errors.Is(err, ErrHoldFull)) || (c.ok && got.Since != now) {
			t.Errorf("%s: %v", name, err)
		}
	}
	late := item(1, 2, 1)
	late.Until = now
	if _, err := Hold(nil, late, 1, now); !errors.Is(err, ErrHoldTime) {
		t.Error(err)
	}
	long := item(1, 2, 1)
	long.Until = now.Add(10 * party.MaxLifetime)
	if got, err := Hold(nil, long, 1, now); err != nil || !got.Until.Equal(now.Add(party.MaxLifetime)) {
		t.Error(got.Until, err)
	}
}

// spec: SPO-Xmail-OUT-003
func TestStatusOfAHeldItem(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	i := Item{State: Waiting, HeldAt: now, HeldBy: []string{"hank"}, Expires: now}
	for want, f := range map[string]func(*Item){
		"waiting: held by hank's device for bob since 2027-01-15 08:00 UTC; no word yet that bob has it":                             func(*Item) {},
		"waiting: held by hank's device and ida's device for bob since 2027-01-15 08:00 UTC; no word yet that bob has it":            func(i *Item) { i.HeldBy = append(i.HeldBy, "ida") },
		"expired at 2027-01-15 08:00 UTC: held by hank's device, and no word came that bob has it; it is not sent any more":          func(i *Item) { i.State = Expired },
		"withdrawn at 2027-01-15 08:00 UTC: what it was about was closed; the copy held by hank's device may still have reached bob": func(i *Item) { i.State, i.At = Withdrawn, now },
		"delivered to bob's device at 2027-01-15 08:00 UTC":                                                                          func(i *Item) { i.State, i.At = Delivered, now },
	} {
		x := i
		x.HeldBy = append([]string(nil), i.HeldBy...)
		f(&x)
		if got := Status(x, "bob", Route{}, now); got != want {
			t.Errorf("%q\nwant %q", got, want)
		}
	}
}

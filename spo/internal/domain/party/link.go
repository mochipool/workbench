package party

import (
	"errors"
	"fmt"
	"time"
)

// ErrOldCard: a card that is not newer than the one already imported.
var ErrOldCard = errors.New("party: that link card is not newer than the one already imported")

// LinkIdentity is what a party's link card said, as far as it is public
// (SPO-Xpeerlink-OUT-201): the node key the party dials THIS device under, a
// key it uses for no other device, and when the card was made. The other half
// of the card, the party's address, is a Secret record.
type LinkIdentity struct {
	Dial NodeKey
	// Carded is the creation time of the card: an older card never replaces a
	// newer one.
	Carded time.Time
}

// Clone is a copy (nil stays nil).
func (l *LinkIdentity) Clone() *LinkIdentity {
	if l == nil {
		return nil
	}
	c := *l
	return &c
}

// Linkable reports that the party can be a peer of the link: it is active and
// its identity publishes the node key it listens under. No role is needed: the
// link carries envelopes, and what an envelope may ask is decided when it is
// opened.
func (p Party) Linkable() bool { return p.Active() && p.Identity.Node != nil }

// CheckDialKey refuses a dial key that names anyone else: the zero key, one that
// is any active party's listen or dial key (of the party itself, only its listen
// key), or this device's own listen key. A node key in two places could take one
// party's connection for another's (SPO-Xpeerlink-PRE-202).
func CheckDialKey(k NodeKey, of Fingerprint, own *NodeKey, existing []Party) error {
	if zero32(k) {
		return bad("dial key")
	}
	if own != nil && k == *own {
		return fmt.Errorf("%w: this device", ErrNodeKeyInUse)
	}
	for _, q := range existing {
		if q.Fingerprint == of && q.Active() && q.Identity.Node != nil && *q.Identity.Node == k {
			return fmt.Errorf("%w: %s", ErrNodeKeyInUse, q.Name)
		}
	}
	return keyFree(k, of, existing)
}

// LinkCard: any party to any party that enrolled it. [address, listen node key,
// dial node key]. It gives the recipient what it needs to reach the sender and to
// admit it. The address is a Secret (SPO-Xparty-SEC-001) and is redacted in every
// format verb.
type LinkCard struct {
	Address string
	// Node is the sender's listen key: the one its identity document names.
	Node NodeKey
	// Dial is the key the sender dials the recipient under, and nobody else.
	Dial NodeKey
}

func (LinkCard) Type() Type { return TypeLinkCard }

func (m LinkCard) Validate() error {
	switch {
	case m.Address == "" || len(m.Address) > MaxAddressBytes || !cleanText(m.Address):
		return bad("tailcat address")
	case zero32(m.Node):
		return bad("node key")
	case zero32(m.Dial) || m.Dial == m.Node:
		return bad("dial key")
	}
	return nil
}

func (m LinkCard) String() string   { return "LinkCard{[redacted]}" }
func (m LinkCard) GoString() string { return m.String() }

// MaxCardLifetime is how long a link card may be imported after it was made.
const MaxCardLifetime = 7 * 24 * time.Hour

// MaxPictureLifetime is the longest a card may name for itself: a picture that is
// handed out like a business card is used for longer than a week.
const MaxPictureLifetime = 366 * 24 * time.Hour

// LinkHello opens a connection of the link, once from each side
// (SPO-Xpeerlink-SEC-202). [listener, dial node key, listen node key, answered
// message id]. It is signed by the party's identity and names both keys of the
// tunnel, so it says "this party is the one at this end of this tunnel" and is
// worth nothing on another.
type LinkHello struct {
	// Listener is false in the Hello of the side that dialled, true in the
	// answer.
	Listener bool
	// Dial and Listen are the node keys of the tunnel's two ends.
	Dial, Listen NodeKey
	// Answers is the message id of the Hello this one answers: the answer is as
	// fresh as the question. Zero in the first.
	Answers MessageID
}

func (LinkHello) Type() Type { return TypeLinkHello }

func (m LinkHello) Validate() error {
	switch {
	case zero32(m.Dial) || zero32(m.Listen) || m.Dial == m.Listen:
		return bad("node keys of the tunnel")
	case m.Listener == (m.Answers == MessageID{}):
		return bad("answered message id")
	}
	return nil
}

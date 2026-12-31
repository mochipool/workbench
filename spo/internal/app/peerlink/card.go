package peerlink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// A link card file carries what one operator gives another to meet: the public
// identity document and, signed by that identity, how to reach the device, the
// wallet proof that vouches for it and public stake keys. It is either sealed to
// one enrolled party (the address inside an envelope only that party opens) or
// open (no envelope), so that two operators who have nothing of each other yet
// need one file each.
//
// A file is untrusted input: it is bounded before it is parsed, parsed strictly,
// and nothing in it is used before both signatures verify. Who the identity
// belongs to is decided by the fingerprint groups an operator types.

// MaxCardFile bounds a card file.
const MaxCardFile = 64 << 10

const (
	maxCardStakeKey = 1024
	maxCardProof    = 2048
)

// Card refusals.
var (
	// ErrCardExpired: a card is taken for MaxCardLifetime after it was made.
	ErrCardExpired = errors.New("the card is older than 7 days (or dated in the future): ask for a new one")
	// ErrCardOver: the end that the card itself names has passed.
	ErrCardOver = errors.New("the time of this card is over: ask for a new one")
	// ErrCardNoAddress: the card holds no link address.
	ErrCardNoAddress = errors.New("the card holds no link address (its maker was offline, or has no node key): ask for a card made where they can connect")
)

var stakeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// StakeOffer is a public stake key an owner shares: the key file and the name
// they know it by.
type StakeOffer struct {
	Name string `json:"name"`
	Key  []byte `json:"key"`
}

type cardFile struct {
	Version  int    `json:"spoLinkCard"`
	Identity []byte `json:"identity"`
	Card     []byte `json:"card,omitempty"`
	Body     []byte `json:"body,omitempty"`
	Sig      []byte `json:"sig,omitempty"`
}

type cardBody struct {
	Created int64        `json:"created"`
	Address string       `json:"address,omitempty"`
	Proof   []byte       `json:"proof,omitempty"`
	Stake   []StakeOffer `json:"stake,omitempty"`
	// Sealed is the SHA-256 of the envelope, so that the signed content and the
	// sealed card cannot be taken apart.
	Sealed string `json:"sealed,omitempty"`
	// ValidUntil is the last time the card is taken, of a card that was made for
	// longer or shorter than MaxCardLifetime (SPO-Xpeerlink-INV-210).
	ValidUntil int64 `json:"validUntil,omitempty"`
	// AccessUntil makes it an access card: its maker lets the party it is sealed to in
	// until then (SPO-Xpeerlink-OUT-211).
	AccessUntil int64 `json:"accessUntil,omitempty"`
	// Title is the line under the name on the picture of the card; of an access card, the
	// name that whom it is for has chosen.
	Title string `json:"title,omitempty"`
}

// Card is a card file that was read and verified.
type Card struct {
	Version int
	// Identity is the identity document as carried; Document is its decoding,
	// with its signature verified.
	Identity []byte
	Document party.Document
	// Envelope is the sealed link card, nil for an open one.
	Envelope []byte
	// What follows is empty for a card of version 1.
	Created time.Time
	Address string // of an open card; a sealed one keeps it in the envelope
	Proof   []byte // a binding file (SPO-Xparty-IF-009)
	Stake   []StakeOffer
	// ValidUntil is the last time the card is taken.
	ValidUntil time.Time
	// AccessUntil is the end of the access an access card grants, zero for any other.
	AccessUntil time.Time
	// Title is a text of the card's maker, signed with the rest.
	Title string
}

// Sealed reports that only one party can open the card.
func (c Card) Sealed() bool { return len(c.Envelope) != 0 }

func (c Card) String() string   { return "Card{[redacted]}" }
func (c Card) GoString() string { return c.String() }

func splitFile(file []byte) (cardFile, bool) {
	var f cardFile
	if len(file) > MaxCardFile || ports.UnmarshalStrict(file, &f) != nil || len(f.Identity) == 0 {
		return f, false
	}
	switch f.Version {
	case 1:
		return f, len(f.Card) != 0 && f.Body == nil && f.Sig == nil
	case 2:
		return f, len(f.Body) != 0 && len(f.Sig) != 0
	}
	return f, false
}

// SplitCard takes a card file apart, verifying nothing. ok is false when the
// bytes are something else, an identity document for one. sealed is empty for an
// open card.
func SplitCard(file []byte) (identity, sealed []byte, ok bool) {
	f, ok := splitFile(file)
	if !ok {
		return nil, nil, false
	}
	return f.Identity, f.Card, true
}

// ReadCard reads a card file and verifies its identity document and, for a card
// of version 2, the signature of its content and its age.
//
// spec: SPO-Xpeerlink-INV-207
func ReadCard(kit partyport.IdentityKit, file []byte, now time.Time) (Card, error) {
	f, ok := splitFile(file)
	if !ok {
		return Card{}, ErrNotCard
	}
	doc, err := kit.ParseDocument(f.Identity)
	if err != nil {
		return Card{}, err
	}
	if err := doc.Verify(); err != nil {
		return Card{}, err
	}
	c := Card{Version: f.Version, Identity: f.Identity, Document: doc, Envelope: f.Card}
	if f.Version == 1 {
		return c, nil
	}
	if err := doc.VerifyCard(f.Body, f.Sig); err != nil {
		return Card{}, err
	}
	var b cardBody
	if err := ports.UnmarshalStrict(f.Body, &b); err != nil {
		return Card{}, fmt.Errorf("%w: %v", ErrNotCard, err)
	}
	sealed := ""
	if len(f.Card) != 0 {
		sum := sha256.Sum256(f.Card)
		sealed = hex.EncodeToString(sum[:])
	}
	if b.Sealed != sealed || (sealed != "" && b.Address != "") {
		return Card{}, party.ErrCardSignature
	}
	c.Created = time.Unix(b.Created, 0).UTC()
	c.ValidUntil = c.Created.Add(party.MaxCardLifetime)
	if b.ValidUntil != 0 {
		c.ValidUntil = time.Unix(b.ValidUntil, 0).UTC()
	}
	if b.AccessUntil != 0 {
		c.AccessUntil = time.Unix(b.AccessUntil, 0).UTC()
	}
	life := c.ValidUntil.Sub(c.Created)
	if life < 0 || life > party.MaxPictureLifetime || (b.AccessUntil != 0 && (sealed == "" || !c.AccessUntil.Equal(c.ValidUntil))) {
		return Card{}, fmt.Errorf("%w: its dates cannot be", ErrNotCard)
	}
	if now.After(c.ValidUntil) || c.Created.Sub(now) > party.ClockSkew {
		if b.ValidUntil == 0 || now.Before(c.ValidUntil) { // made in the future: a clock is wrong
			return Card{}, ErrCardExpired
		}
		return Card{}, fmt.Errorf("%w (until %s)", ErrCardOver, c.ValidUntil.Format("2006-01-02 15:04 MST"))
	}
	if len(b.Address) > party.MaxAddressBytes || len(b.Proof) > maxCardProof || len(b.Stake) > party.MaxCardStakeKeys {
		return Card{}, fmt.Errorf("%w: a part of it is too large", ErrNotCard)
	}
	if err := party.CheckCardTitle(b.Title); err != nil {
		return Card{}, fmt.Errorf("%w: %v", ErrNotCard, err)
	}
	seen := map[string]bool{}
	for _, s := range b.Stake {
		if !stakeName.MatchString(s.Name) || seen[s.Name] || len(s.Key) == 0 || len(s.Key) > maxCardStakeKey {
			return Card{}, fmt.Errorf("%w: a stake key in it has no usable name or size", ErrNotCard)
		}
		seen[s.Name] = true
	}
	c.Address, c.Proof, c.Stake, c.Title = b.Address, b.Proof, b.Stake, b.Title
	return c, nil
}

// CardContent is what a card gives beside the identity.
type CardContent struct {
	// Address is this device's link address, nil when the card carries none
	// (only an open card may).
	Address *ports.Secret
	Proof   []byte
	Stake   []StakeOffer
	// ValidFor is how long the card is taken; zero is MaxCardLifetime.
	ValidFor time.Duration
	// AccessUntil makes a sealed card an access card that ends then.
	AccessUntil time.Time
	// Title is printed on the picture of the card.
	Title string
}

// ExportCard makes this device's card. With to, the address and the key this
// device dials that party under are sealed to it. Without, the card is open: the
// address is in it in the clear, and it names no dial key (SPO-Xpeerlink-OUT-205).
//
// spec: SPO-Xpeerlink-OUT-201, SPO-Xpeerlink-OUT-205
func (s Service) ExportCard(ctx context.Context, to *party.Party, c CardContent, dial party.NodeKey) ([]byte, error) {
	var doc []byte
	var id party.Identity
	if err := s.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		doc, id, err = s.own(r)
		if to == nil && errors.Is(err, ErrNoNode) {
			err = nil // an open card may carry no address
		}
		return err
	}); err != nil {
		return nil, err
	}
	local, err := s.Kit.Local(ctx)
	if err != nil {
		return nil, err
	}
	defer local.Destroy()
	now := s.Clock.Now()
	f := cardFile{Version: 2, Identity: doc}
	b := cardBody{Created: now.Unix(), Proof: c.Proof, Stake: c.Stake, Title: c.Title}
	if err := party.CheckCardTitle(c.Title); err != nil {
		return nil, err
	}
	seal := party.MaxCardLifetime
	if !c.AccessUntil.IsZero() {
		if to == nil {
			return nil, errors.New("an access card is for one party")
		}
		if err := party.CheckUntil(c.AccessUntil, now); err != nil {
			return nil, err
		}
		b.AccessUntil, b.ValidUntil = c.AccessUntil.Unix(), c.AccessUntil.Unix()
		seal = min(seal, c.AccessUntil.Sub(now))
	} else if c.ValidFor != 0 {
		if c.ValidFor < time.Minute || c.ValidFor > party.MaxPictureLifetime {
			return nil, errors.New("a card is valid for one minute to 366 days")
		}
		if to != nil && c.ValidFor > party.MaxCardLifetime {
			return nil, errors.New("a card sealed to one party is taken for 7 days at most")
		}
		b.ValidUntil = now.Add(c.ValidFor).Unix()
	}
	var address string
	if c.Address != nil {
		if err := c.Address.Use(func(a []byte) error { address = string(a); return nil }); err != nil {
			return nil, err
		}
	}
	ev := party.Event{At: now, Kind: "link-card-made", Detail: "not sealed to anybody"}
	if to != nil {
		env, _, err := local.Seal(to.Identity, party.LinkCard{Address: address, Node: *id.Node, Dial: dial}, now, now.Add(seal))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(env)
		f.Card, b.Sealed = env, hex.EncodeToString(sum[:])
		ev = party.Event{At: now, Kind: "link-card-sealed", Peer: to.Fingerprint.String(), Detail: to.Name}
	} else {
		b.Address = address
	}
	if f.Body, err = json.Marshal(b); err != nil {
		return nil, err
	}
	sig, err := local.SignCard(f.Body)
	if err != nil {
		return nil, err
	}
	f.Sig = sig[:]
	out, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxCardFile {
		return nil, errors.New("the card would be larger than a card may be: share fewer stake keys")
	}
	if err := s.Store.Update(ctx, func(w ports.NamedWriter) error { return partylog.Append(w, ev) }); err != nil {
		return nil, err
	}
	return out, nil
}

// importOpen takes an open card of an enrolled party. Its content is signed by
// the identity that was enrolled; the key to admit is derived from the two node
// keys.
func (s Service) importOpen(ctx context.Context, c Card) (party.Party, error) {
	node := c.Document.Identity.Node
	if node == nil {
		return party.Party{}, ErrPeerNoNode
	}
	if c.Address == "" {
		return party.Party{}, ErrCardNoAddress
	}
	if s.PeerDial == nil {
		return party.Party{}, errors.New("this build cannot derive a peer's dial key")
	}
	// this device's own node key is needed for the derivation; say so first
	if err := s.Store.View(ctx, func(r ports.NamedReader) error { _, _, err := s.own(r); return err }); err != nil {
		return party.Party{}, err
	}
	dial, err := s.PeerDial(*node)
	if err != nil {
		return party.Party{}, err
	}
	addr, err := s.Guard([]byte(c.Address))
	if err != nil {
		return party.Party{}, err
	}
	defer addr.Destroy()
	if err := addr.Use(func(b []byte) error { return s.CheckAddress(b, *node) }); err != nil {
		return party.Party{}, err
	}
	now := s.Clock.Now()
	var out party.Party
	err = s.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, own, err := s.own(w)
		if err != nil {
			return err
		}
		lookup, err := s.lookup(w)
		if err != nil {
			return err
		}
		p, ok := lookup(c.Document.Identity.Fingerprint())
		switch {
		case !ok || !p.Active():
			return ErrNotPeer
		case !p.Linkable():
			return ErrPeerNoNode
		case *p.Identity.Node != *node:
			return errors.New("the card names another node key than the identity you enrolled")
		}
		if out, err = s.Parties.SetLink(w, p.Name, party.LinkIdentity{Dial: dial, Carded: c.Created}, own.Node); err != nil {
			return err
		}
		if err := w.PutSecret(peerport.PeerAddress(out.Name), addr); err != nil {
			return err
		}
		return partylog.Append(w, party.Event{At: now, Kind: "link-card-imported", Peer: out.Fingerprint.String(), Detail: out.Name})
	})
	return out, err
}

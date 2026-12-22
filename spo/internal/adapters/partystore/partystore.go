// Package partystore implements ports.PartyRegistry and ports.ReplayLog over
// ports.NamedStore records. It keeps no state of its own: every method takes the
// Reader or Writer of the caller's transaction, so a registry change or a
// replay entry commits together with the effect it belongs to
// (SPO-Xparty-INV-007).
//
// Both are one blob each (kinds PartyRecords and PartyReplay, name "all" and
// "log"), because the Store port has no listing and one blob commits
// atomically. The registry is read whole, which is fine for the tens of
// parties an operator enrols; the replay log is capped (MaxReplayEntries).
// What the registry may hold is decided by its root, party.Registry; this
// package only reads and writes it.
package partystore

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/platform/strictjson"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var (
	recordsRef = ports.NamedRef{Name: "all", Kind: ports.PartyRecords}
	replayRef  = ports.NamedRef{Name: "log", Kind: ports.PartyReplay}
)

// ErrCorrupt: a stored record does not parse or does not match itself.
var ErrCorrupt = errors.New("partystore: stored record is corrupt")

// Registry is the party registry over Store records.
type Registry struct{}

var _ ports.PartyRegistry = Registry{}

// partyJSON is the stored form of one party. Keys are hex.
type partyJSON struct {
	Name        string   `json:"name"`
	Label       string   `json:"label"`
	Ed25519     string   `json:"ed25519"`
	X25519      string   `json:"x25519"`
	Node        string   `json:"node,omitempty"`
	Created     int64    `json:"created"`
	Fingerprint string   `json:"fingerprint"`
	Roles       []string `json:"roles"`
	// Scope is what a signing request between us and the party may be about.
	// A record without one (an older record) reads as the zero Scope, which
	// allows nothing; the older "pools" list is not carried over.
	Scope      *scopeJSON `json:"scope,omitempty"`
	State      string     `json:"state"`
	EnrolledAt int64      `json:"enrolled_at"`
	// Proof is the party's wallet proof (SPO-Xparty-OUT-007); absent for none,
	// and in every record written before wallet proofs existed.
	Proof *proofJSON `json:"relay,omitempty"`
	// Link is what the party's link card said (SPO-Xpeerlink-OUT-201); absent for
	// none, and in every record written before the link existed.
	Link *linkJSON `json:"link,omitempty"`
	// Pools is the list of the records before scopes. It is known so that such a
	// record is not refused as unknown, and it is never read or written.
	Pools json.RawMessage `json:"pools,omitempty"`
}

// proofJSON is the stored wallet proof: hex in lower case, the times in unix
// seconds. Every field is required.
type proofJSON struct {
	WalletKey string `json:"wallet_key"`
	Device    string `json:"device"`
	From      int64  `json:"from"`
	Until     int64  `json:"until"`
	Statement string `json:"statement"`
	COSEKey   string `json:"cose_key"`
}

type linkJSON struct {
	Dial   string `json:"dial"`
	Carded int64  `json:"carded"`
}

type scopeJSON struct {
	KeyRoles []string `json:"key_roles"`
	Pools    []string `json:"pools"`
	Unscoped bool     `json:"unscoped"`
	// Wallets are script hashes, in hexadecimal.
	Wallets []string `json:"shared_wallets,omitempty"`
}

func toJSON(p party.Party) partyJSON {
	j := partyJSON{Name: p.Name, Label: p.Identity.Label, Ed25519: hex.EncodeToString(p.Identity.Ed25519[:]),
		X25519: hex.EncodeToString(p.Identity.X25519[:]), Created: p.Identity.Created.Unix(),
		Fingerprint: hex.EncodeToString(p.Fingerprint[:]), State: string(p.State), EnrolledAt: p.EnrolledAt.Unix()}
	if p.Identity.Node != nil {
		j.Node = hex.EncodeToString(p.Identity.Node[:])
	}
	for _, r := range p.Roles {
		j.Roles = append(j.Roles, string(r))
	}
	sc := &scopeJSON{Pools: p.Scope.Pools, Unscoped: p.Scope.Unscoped}
	for _, r := range p.Scope.KeyRoles {
		sc.KeyRoles = append(sc.KeyRoles, string(r))
	}
	for _, w := range p.Scope.Wallets {
		sc.Wallets = append(sc.Wallets, hex.EncodeToString(w[:]))
	}
	j.Scope = sc
	if r := p.Proof; r != nil {
		j.Proof = &proofJSON{WalletKey: hex.EncodeToString(r.WalletKey[:]), Device: hex.EncodeToString(r.Device[:]), From: r.From, Until: r.Until,
			Statement: hex.EncodeToString(r.Statement), COSEKey: hex.EncodeToString(r.Key)}
	}
	if l := p.Link; l != nil {
		j.Link = &linkJSON{Dial: hex.EncodeToString(l.Dial[:]), Carded: l.Carded.Unix()}
	}
	return j
}

func unhex(dst []byte, s string) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return ErrCorrupt
	}
	copy(dst, b)
	return nil
}

// canonHex decodes lower-case, even-length hex of 1 to max bytes; the length is
// checked before anything is decoded.
func canonHex(s string, max int) ([]byte, error) {
	if len(s) == 0 || len(s) > 2*max || len(s)%2 != 0 {
		return nil, ErrCorrupt
	}
	b, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(b) != s {
		return nil, ErrCorrupt
	}
	return b, nil
}

// proofOf reads the stored wallet proof of the party with fingerprint fp and
// verifies it again: the evidence must say what the record says, for fp
// (SPO-Xparty-OUT-007).
func proofOf(j *proofJSON, fp party.Fingerprint) (*party.WalletProof, error) {
	r := &party.WalletProof{From: j.From, Until: j.Until}
	if err := errors.Join(unhexCanon(r.WalletKey[:], j.WalletKey), unhexCanon(r.Device[:], j.Device)); err != nil {
		return nil, fmt.Errorf("%w: wallet proof", ErrCorrupt)
	}
	var err error
	if r.Statement, err = canonHex(j.Statement, walletproof.MaxSign1Bytes); err != nil {
		return nil, fmt.Errorf("%w: wallet proof statement", ErrCorrupt)
	}
	if r.Key, err = canonHex(j.COSEKey, walletproof.MaxKeyBytes); err != nil {
		return nil, fmt.Errorf("%w: wallet proof key", ErrCorrupt)
	}
	why, err := peerproof.Recheck(*r, fp)
	if err != nil {
		return nil, fmt.Errorf("%w: wallet proof: %v", ErrCorrupt, err)
	}
	// Evidence that is intact as a record but no longer verifies does not lock
	// the registry: the party loads without a route, the bytes stay as they are
	// (toJSON writes them back unchanged) until the operator replaces or clears
	// them, and every command that shows the party says so.
	r.Unverified = why
	return r, nil
}

func unhexCanon(dst []byte, s string) error {
	if len(s) != 2*len(dst) {
		return ErrCorrupt
	}
	b, err := canonHex(s, len(dst))
	if err != nil {
		return err
	}
	copy(dst, b)
	return nil
}

func fromJSON(j partyJSON) (party.Party, error) {
	id := party.Identity{Label: j.Label, Created: time.Unix(j.Created, 0).UTC()}
	var fp party.Fingerprint
	if err := errors.Join(unhex(id.Ed25519[:], j.Ed25519), unhex(id.X25519[:], j.X25519), unhex(fp[:], j.Fingerprint)); err != nil {
		return party.Party{}, ErrCorrupt
	}
	if j.Node != "" {
		id.Node = new(party.NodeKey)
		if err := unhex(id.Node[:], j.Node); err != nil {
			return party.Party{}, err
		}
	}
	// The fingerprint is derived, never trusted from the record.
	if id.Fingerprint() != fp {
		return party.Party{}, fmt.Errorf("%w: fingerprint does not match keys", ErrCorrupt)
	}
	p := party.Party{Identity: id, Fingerprint: fp, Name: j.Name, State: party.State(j.State),
		EnrolledAt: time.Unix(j.EnrolledAt, 0).UTC()}
	for _, r := range j.Roles {
		p.Roles = append(p.Roles, party.Role(r))
	}
	if j.Scope != nil {
		p.Scope = party.Scope{Pools: j.Scope.Pools, Unscoped: j.Scope.Unscoped}
		for _, r := range j.Scope.KeyRoles {
			p.Scope.KeyRoles = append(p.Scope.KeyRoles, custody.Role(r))
		}
		for _, w := range j.Scope.Wallets {
			var h [28]byte
			if err := unhex(h[:], w); err != nil {
				return party.Party{}, err
			}
			p.Scope.Wallets = append(p.Scope.Wallets, h)
		}
	}
	if p.State != party.StateActive && p.State != party.StateRevoked {
		return party.Party{}, fmt.Errorf("%w: state %q", ErrCorrupt, j.State)
	}
	if j.Proof != nil {
		r, err := proofOf(j.Proof, fp)
		if err != nil {
			return party.Party{}, err
		}
		p.Proof = r
	}
	if j.Link != nil {
		p.Link = &party.LinkIdentity{Carded: time.Unix(j.Link.Carded, 0).UTC()}
		if err := unhexCanon(p.Link.Dial[:], j.Link.Dial); err != nil || p.Link.Dial == (party.NodeKey{}) {
			return party.Party{}, fmt.Errorf("%w: link identity", ErrCorrupt)
		}
	}
	return p, nil
}

func load(r ports.NamedReader) ([]party.Party, error) {
	b, err := r.Get(recordsRef)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var js []partyJSON
	if err := strictjson.Unmarshal(b, &js); err != nil {
		// an unknown key is most likely a record written by a newer version: it
		// is refused, never loaded with the key dropped (SPO-Xparty-OUT-007)
		return nil, fmt.Errorf("%w (written by a newer version, or damaged): %v", ErrCorrupt, err)
	}
	out := make([]party.Party, 0, len(js))
	for _, j := range js {
		p, err := fromJSON(j)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func store(w ports.NamedWriter, ps []party.Party) error {
	slices.SortFunc(ps, func(a, b party.Party) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	js := make([]partyJSON, 0, len(ps))
	for _, p := range ps {
		js = append(js, toJSON(p))
	}
	b, err := json.Marshal(js)
	if err != nil {
		return err
	}
	return w.Put(recordsRef, b)
}

func (Registry) List(r ports.NamedReader) ([]party.Party, error) { return load(r) }

func (Registry) ByFingerprint(r ports.NamedReader, fp party.Fingerprint) (party.Party, error) {
	ps, err := load(r)
	if err != nil {
		return party.Party{}, err
	}
	for _, p := range ps {
		if p.Fingerprint == fp {
			return p, nil
		}
	}
	return party.Party{}, ports.ErrNotFound
}

func (Registry) ByName(r ports.NamedReader, name string) (party.Party, error) {
	ps, err := load(r)
	if err != nil {
		return party.Party{}, err
	}
	for _, p := range ps {
		if p.Name == name {
			return p, nil
		}
	}
	return party.Party{}, ports.ErrNotFound
}

// Load implements ports.PartyWriter.
func (Registry) Load(r ports.NamedReader) (*party.Registry, error) {
	ps, err := load(r)
	if err != nil {
		return nil, err
	}
	return party.NewRegistry(ps), nil
}

// Save implements ports.PartyWriter.
func (Registry) Save(w ports.NamedWriter, g *party.Registry) error { return store(w, g.Parties()) }

// change is one change of the root between a Load and a Save. A refused change
// writes nothing.
func (reg Registry) change(w ports.NamedWriter, f func(*party.Registry) (party.Party, error)) (party.Party, error) {
	g, err := reg.Load(w)
	if err != nil {
		return party.Party{}, err
	}
	p, err := f(g)
	if errors.Is(err, party.ErrUnknownParty) {
		return p, ports.ErrNotFound
	}
	if err != nil {
		return p, err
	}
	return p, reg.Save(w, g)
}

// The methods below are the root's, each with its own Load and Save, for callers
// that make one change and have no other use for the registry.

// Put is party.Registry.Add.
func (reg Registry) Put(w ports.NamedWriter, p party.Party) error {
	_, err := reg.change(w, func(g *party.Registry) (party.Party, error) { return p, g.Add(p) })
	return err
}

// SetScope is party.Registry.ChangeScope.
func (reg Registry) SetScope(w ports.NamedWriter, name string, scope party.Scope) (party.Party, error) {
	return reg.change(w, func(g *party.Registry) (party.Party, error) { return g.ChangeScope(name, scope) })
}

// SetProof is party.Registry.RecordProof.
func (reg Registry) SetProof(w ports.NamedWriter, name string, r *party.WalletProof) (party.Party, error) {
	return reg.change(w, func(g *party.Registry) (party.Party, error) { return g.RecordProof(name, r) })
}

// SetLink is party.Registry.RecordLink.
func (reg Registry) SetLink(w ports.NamedWriter, name string, l party.LinkIdentity, own *party.NodeKey) (party.Party, error) {
	return reg.change(w, func(g *party.Registry) (party.Party, error) { return g.RecordLink(name, l, own) })
}

// Revoke is party.Registry.Revoke.
func (reg Registry) Revoke(w ports.NamedWriter, name string) (party.Party, error) {
	return reg.change(w, func(g *party.Registry) (party.Party, error) { return g.Revoke(name) })
}

// MaxReplayEntries caps the whole replay log (44 bytes each, about 1.4 MB). A
// full log refuses new messages, never forgets an unexpired id. One sender
// holds at most party.MaxReplayPerSender live entries: over that, that
// sender's messages are refused and no other sender's (SPO-Xparty-INV-022).
const MaxReplayEntries = 32768

// The log is the magic and then entries of sender, id and expiry. A log
// without the magic is the older form, entries of id and expiry only, read
// with no sender (such an entry counts against no sender's quota).
const (
	replayMagic = "RPL2"
	entryLen    = 20 + 16 + 8
	legacyLen   = 16 + 8
)

// Replay is the replay log over Store records.
type Replay struct{}

var _ ports.ReplayLog = Replay{}

type entry struct {
	sender  party.Fingerprint
	id      party.MessageID
	expires int64
}

func loadReplay(r ports.NamedReader, now time.Time) ([]entry, error) {
	b, err := r.Get(replayRef)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []entry
	keep := func(e entry) {
		if e.expires >= now.Unix() { // an id is kept until its expiry has passed
			out = append(out, e)
		}
	}
	if rest, ok := bytes.CutPrefix(b, []byte(replayMagic)); ok {
		if len(rest)%entryLen != 0 {
			return nil, fmt.Errorf("%w: replay log length", ErrCorrupt)
		}
		for ; len(rest) > 0; rest = rest[entryLen:] {
			e := entry{expires: int64(binary.BigEndian.Uint64(rest[36:entryLen]))}
			copy(e.sender[:], rest[:20])
			copy(e.id[:], rest[20:36])
			keep(e)
		}
		return out, nil
	}
	if len(b)%legacyLen != 0 {
		return nil, fmt.Errorf("%w: replay log length", ErrCorrupt)
	}
	for ; len(b) > 0; b = b[legacyLen:] {
		e := entry{expires: int64(binary.BigEndian.Uint64(b[16:legacyLen]))}
		copy(e.id[:], b[:16])
		keep(e)
	}
	return out, nil
}

func (Replay) Seen(r ports.NamedReader, id party.MessageID, now time.Time) (bool, error) {
	es, err := loadReplay(r, now)
	if err != nil {
		return false, err
	}
	for _, e := range es {
		if e.id == id {
			return true, nil
		}
	}
	return false, nil
}

// Record adds id until expires and drops expired entries in the same write.
func (Replay) Record(w ports.NamedWriter, sender party.Fingerprint, id party.MessageID, expires, now time.Time) error {
	es, err := loadReplay(w, now)
	if err != nil {
		return err
	}
	own := 0
	for _, e := range es {
		if e.id == id {
			return ports.ErrReplay
		}
		if e.sender == sender {
			own++
		}
	}
	if own >= party.MaxReplayPerSender || len(es) >= MaxReplayEntries {
		return ports.ErrReplayFull
	}
	es = append(es, entry{sender: sender, id: id, expires: expires.Unix()})
	b := make([]byte, 0, len(replayMagic)+len(es)*entryLen)
	b = append(b, replayMagic...)
	for _, e := range es {
		b = append(b, e.sender[:]...)
		b = append(b, e.id[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(e.expires))
	}
	return w.Put(replayRef, b)
}

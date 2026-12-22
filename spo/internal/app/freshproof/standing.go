package freshproof

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// ---- a newer wallet proof, and a revoke of one ------------------------------------

type storedOffer struct {
	Statement  []byte `json:"statement"`
	Key        []byte `json:"key"`
	Wallet     string `json:"wallet"`
	From       int64  `json:"from"`
	Until      int64  `json:"until"`
	ReceivedAt int64  `json:"receivedAt"`
}

func walletOfHex(s string) (k party.WalletKey, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, false
	}
	copy(k[:], b)
	return k, true
}

// walletKey is the one wallet key of a stored fresh proof, when it is of a key.
func (s storedProof) walletKey() (party.WalletKey, bool) {
	if s.Script {
		return party.WalletKey{}, false
	}
	return walletOfHex(s.Wallet)
}

// onWalletBinding stores a verified offer for the operator. The recorded wallet
// proof does not change: the operator confirms the fingerprint again, as at
// enrolment (SPO-Xparty-PR-007).
//
// spec: SPO-Xmail-IF-010, SPO-Xmail-SEC-003
func (n Service) onWalletBinding(ctx context.Context, o partyport.OpenedEnvelope, m party.WalletBinding, now time.Time) (string, error) {
	if n.Proofs.Binding == nil {
		return "", appmail.Refused(ErrNoProofKit)
	}
	from := o.Sender().Fingerprint
	var before []party.Party
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		_, before, err = n.Lookup(r)
		return err
	}); err != nil {
		return "", err
	}
	next, err := n.Proofs.Binding(ctx, m.Statement, m.Key, from, before, now)
	if err != nil {
		return "", appmail.Refused(fmt.Errorf("the offered wallet proof does not hold: %w", err))
	}
	effect := "proof-offered"
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(ps, func(p party.Party) bool { return p.Fingerprint == from && p.Active() })
		if i < 0 {
			return appmail.Refused(party.ErrNotAuthorised)
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		same, err := parties.OfferedProof(rv, ps[i].Proof, next)
		if err != nil {
			return appmail.Refused(err)
		}
		if same {
			effect = "proof-known"
			return n.Accept(w, o, now, "the wallet proof you have already")
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		st.Offered[appmail.HexFP(from)] = storedOffer{Statement: m.Statement, Key: m.Key, Wallet: hex.EncodeToString(next.WalletKey[:]),
			From: next.From, Until: next.Until, ReceivedAt: now.Unix()}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if err := n.Accept(w, o, now, "a newer wallet proof: nothing changes until you accept it"); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "proof-offered"}
		ev.Peer, ev.Detail = from.String(), fmt.Sprintf("wallet key=%x until=%d; nothing changes until you accept it", next.WalletKey[:], next.Until)
		return partylog.Append(w, ev)
	})
	return effect, err
}

// onWalletRevoke records a revoke that a wallet key signed. It takes effect on
// arrival: it only takes a label away, and the wallet's signature is the
// authority, not the sender's.
//
// spec: SPO-Xmail-IF-011, SPO-Xmail-SEC-003
func (n Service) onWalletRevoke(ctx context.Context, o partyport.OpenedEnvelope, m party.WalletRevoke, now time.Time) (effect, detail string, err error) {
	vr, err := parties.VerifyWalletRevoke(m.Statement, m.Key, now)
	if err != nil {
		return "", "", appmail.Refused(fmt.Errorf("the revoke does not hold: %w", err))
	}
	k := party.WalletKey(vr.Key())
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		names, err := parties.RecordRevoke(w, ps, vr, func(k party.WalletKey) bool {
			for _, x := range st.Offered {
				if w, ok := walletOfHex(x.Wallet); ok && w == k {
					return true
				}
			}
			for _, x := range st.Accepted {
				if w, ok := x.walletKey(); ok && w == k {
					return true
				}
			}
			return false
		}, now)
		if errors.Is(err, parties.ErrRevokeUnknown) {
			return appmail.Refused(err)
		}
		if err != nil {
			return err
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		if err := st.dropWithdrawn(rv); err != nil {
			return err
		}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		effect, detail = "proof-revoke-noted", "no recorded wallet proof ended by it"
		if len(names) > 0 {
			effect, detail = "proof-revoked", "ends the wallet proof of "+strings.Join(names, ", ")
		}
		if err := n.Accept(w, o, now, detail); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: effect}
		ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), fmt.Sprintf("wallet key=%x not-before=%d; %s", k[:], vr.Revoke().NotBefore, detail)
		return partylog.Append(w, ev)
	})
	return effect, detail, err
}

// dropWithdrawn drops the offers that a revoke covers.
func (st *proofState) dropWithdrawn(rv parties.WalletRevokes) error {
	for fp, x := range st.Offered {
		dev, err := appmail.FPOfHex(fp)
		if err != nil {
			return err
		}
		if k, ok := walletOfHex(x.Wallet); ok && rv.Check(party.WalletProof{WalletKey: k, Device: dev, From: x.From, Until: x.Until}) != nil {
			delete(st.Offered, fp)
		}
	}
	return nil
}

// onDeviceRevoke records that a device withdrew the wallet proofs made for it. The
// device can only speak for itself: the signature is checked under the enrolled
// keys of the envelope's sender. Like a wallet's revoke it takes effect on arrival.
//
// spec: SPO-Xmail-IF-061, SPO-Xmail-SEC-003
func (n Service) onDeviceRevoke(ctx context.Context, o partyport.OpenedEnvelope, m party.DeviceRevoke, now time.Time) (effect, detail string, err error) {
	id := o.Sender().Identity
	vr, err := walletproof.VerifyDeviceRevoke(id.Ed25519, id.X25519, m.NotBefore, m.Signature, now.Unix(), walletproof.DefaultPolicy())
	if err != nil {
		return "", "", appmail.Refused(fmt.Errorf("the revoke does not hold: %w", err))
	}
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		names, err := parties.RecordDeviceRevoke(w, ps, vr, now)
		if err != nil {
			return err
		}
		rv, err := parties.ReadRevokes(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		if err := st.dropWithdrawn(rv); err != nil {
			return err
		}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		effect, detail = "proof-revoke-noted", "no recorded wallet proof ended by it"
		if len(names) > 0 {
			effect, detail = "proof-revoked", "the device itself ends its wallet proof: "+strings.Join(names, ", ")
		}
		if err := n.Accept(w, o, now, detail); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: effect}
		ev.Peer, ev.Detail = o.Sender().Fingerprint.String(), fmt.Sprintf("by the device's own key, not-before=%d; %s", vr.NotBefore(), detail)
		return partylog.Append(w, ev)
	})
	return effect, detail, err
}

// Take is the effect of an admitted message about a wallet proof.
func (n Service) Take(ctx context.Context, o partyport.OpenedEnvelope, body party.Body, via envelopeport.TransportKind, now time.Time) (h appmail.Handled, err error) {
	h = appmail.Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true}
	switch m := body.(type) {
	case party.ProofChallenge:
		h.Effect = "proof-asked"
		err = n.onProofChallenge(ctx, o, m, via, now)
	case party.ProofAnswer:
		h.Effect, err = n.onProofAnswer(ctx, o, m, now)
	case party.WalletBinding:
		h.Effect, err = n.onWalletBinding(ctx, o, m, now)
	case party.WalletRevoke:
		h.Effect, h.Reason, err = n.onWalletRevoke(ctx, o, m, now)
	case party.DeviceRevoke:
		h.Effect, h.Reason, err = n.onDeviceRevoke(ctx, o, m, now)
	case party.ProofRenewal:
		h.Effect, err = n.onProofRenewal(ctx, o, m, now)
	default:
		err = fmt.Errorf("a %s is not about a wallet proof", o.Type())
	}
	return h, err
}

// ---- asking for a newer wallet proof --------------------------------------------

// renewalTTL is how long a question for a newer wallet proof stands, on both sides.
const renewalTTL = mail.DefaultTTL

// storedRenewal is a question for a newer standing proof: when it was asked or
// arrived, and the end of the proof that the asking side has (0: none).
type storedRenewal struct {
	At    int64 `json:"at"`
	Until int64 `json:"until,omitempty"`
}

// AskRenewal asks each named party for a newer wallet proof of its device, in
// place of an earlier question that still waits in the outbox. Nothing is stored
// about the party but that it was asked.
//
// spec: SPO-Xmail-IF-062
func (n Service) AskRenewal(ctx context.Context, names []string) ([]mail.OutItem, error) {
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return nil, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	exp := now.Add(renewalTTL)
	var items []mail.OutItem
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		items = nil
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		for _, name := range names {
			p, err := appmail.ActiveNamed(ps, name)
			if errors.Is(err, ports.ErrNotFound) {
				return fmt.Errorf("no enrolled party is named %q: %w", name, err)
			}
			if err != nil {
				return err
			}
			q := party.ProofRenewal{}
			if p.Proof != nil && p.Proof.Unverified == "" {
				q.Until = p.Proof.Until
			}
			env, id, err := local.Seal(p.Identity, q, now, exp)
			if err != nil {
				return err
			}
			items = append(items, mail.OutItem{ID: appmail.HexID(id), To: appmail.HexFP(p.Fingerprint), Type: string(q.Type()), Expires: exp.Unix(), Envelope: env})
			st.RenewalAsked[appmail.HexFP(p.Fingerprint)] = storedRenewal{At: now.Unix(), Until: q.Until}
			ev := party.Event{At: now, Kind: "mail-queued"}
			ev.Peer, ev.Detail = p.Fingerprint.String(), string(q.Type())+" "+appmail.HexID(id)
			if err := partylog.Append(w, ev); err != nil {
				return err
			}
		}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if err := n.Change(w, func(b *mail.Outbox) (changed bool, err error) {
			for _, x := range items {
				to, err := x.Recipient()
				if err != nil {
					return false, err
				}
				changed = b.Supersede(party.TypeProofRenewal, to, now) || changed
			}
			return changed, nil
		}); err != nil {
			return err
		}
		return n.Queue(w, now, local.Identity().Fingerprint(), items...)
	})
	return items, err
}

// onProofRenewal lists the question for the operator. One question of a party is
// open at a time; the same again only brings its date up to date.
//
// spec: SPO-Xmail-IF-062, SPO-Xmail-SEC-003
func (n Service) onProofRenewal(ctx context.Context, o partyport.OpenedEnvelope, m party.ProofRenewal, now time.Time) (effect string, err error) {
	from := appmail.HexFP(o.Sender().Fingerprint)
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		_, open := st.RenewalWanted[from]
		st.RenewalWanted[from] = storedRenewal{At: now.Unix(), Until: m.Until}
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if open {
			effect = "proof-renewal-again"
			return n.Once(w, o, now)
		}
		effect = "proof-renewal-asked"
		if err := n.Accept(w, o, now, "asks for a newer wallet proof of this device: nothing is sent until you send it"); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "proof-renewal-asked"}
		ev.Peer = o.Sender().Fingerprint.String()
		return partylog.Append(w, ev)
	})
	return effect, err
}

// SettleRenewal closes a party's question when the binding that goes to it ends
// later than the one the party has.
func SettleRenewal(w ports.NamedWriter, ps []party.Party, fp party.Fingerprint, b party.WalletBinding, now time.Time) error {
	st, err := readProofs(w, ps, now)
	if err != nil {
		return err
	}
	q, ok := st.RenewalWanted[appmail.HexFP(fp)]
	if !ok {
		return nil
	}
	sm, err := walletproof.ParseStatement(b.Statement)
	if err != nil {
		return err
	}
	pb, err := walletproof.ParseBinding(sm.Payload())
	if err != nil {
		return err
	}
	if pb.Until <= q.Until {
		return nil
	}
	delete(st.RenewalWanted, appmail.HexFP(fp))
	return writeJSON(w, proofsRef, st)
}

// ForgetAsked forgets that a party, by its fingerprint as the records write it, was
// asked for a newer proof: the question never left.
func (n Service) ForgetAsked(w ports.NamedWriter, to string, now time.Time) error {
	_, ps, err := n.Lookup(w)
	if err != nil {
		return err
	}
	st, err := readProofs(w, ps, now)
	if err != nil {
		return err
	}
	delete(st.RenewalAsked, to)
	return writeJSON(w, proofsRef, st)
}

// Renewal is an open question for a newer wallet proof. Has is the end of the proof
// that the asking side has, zero for none.
type Renewal struct {
	Name     string
	At       time.Time
	Has      time.Time
	RunsOut  time.Time
	Identity party.Fingerprint
}

func renewals(m map[string]storedRenewal, ps []party.Party) (out []Renewal) {
	for _, p := range ps {
		q, ok := m[appmail.HexFP(p.Fingerprint)]
		if !ok {
			continue
		}
		x := Renewal{Name: p.Name, Identity: p.Fingerprint, At: time.Unix(q.At, 0).UTC(), RunsOut: time.Unix(q.At, 0).Add(renewalTTL).UTC()}
		if q.Until > 0 {
			x.Has = time.Unix(q.Until, 0).UTC()
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Renewal) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Renewals lists the open questions for a newer wallet proof, by local name:
// wanted are those that parties asked this device, asked those of this operator
// that brought no newer proof yet.
//
// spec: SPO-Xmail-IF-062
func (n Service) Renewals(ctx context.Context) (wanted, asked []Renewal, err error) {
	err = n.Store.View(ctx, func(r ports.NamedReader) error {
		_, ps, err := n.Lookup(r)
		if err != nil {
			return err
		}
		st, err := readProofs(r, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		wanted = renewals(st.RenewalWanted, ps)
		for _, p := range ps { // answered: offered, or recorded since
			k := appmail.HexFP(p.Fingerprint)
			q := st.RenewalAsked[k]
			if _, ok := st.Offered[k]; ok || p.Proof != nil && p.Proof.Until > q.Until {
				delete(st.RenewalAsked, k)
			}
		}
		asked = renewals(st.RenewalAsked, ps)
		return nil
	})
	return wanted, asked, err
}

// ErrNoRenewal: the party asked for no newer wallet proof.
var ErrNoRenewal = errors.New("no question of that party for a newer wallet proof waits for you")

// DropRenewal removes a party's question without an answer.
//
// spec: SPO-Xmail-IF-062
func (n Service) DropRenewal(ctx context.Context, name string) error {
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		p, err := appmail.ActiveNamed(ps, name)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		if _, ok := st.RenewalWanted[appmail.HexFP(p.Fingerprint)]; !ok {
			return ErrNoRenewal
		}
		delete(st.RenewalWanted, appmail.HexFP(p.Fingerprint))
		return writeJSON(w, proofsRef, st)
	})
}

// ProofOffer is a newer wallet proof that a party offers.
type ProofOffer struct {
	Name           string
	WalletKey      party.WalletKey
	From, Until    time.Time
	ReceivedAt     time.Time
	Statement, Key []byte
}

// ProofOffers lists the offers that wait for the operator, by local name.
func (n Service) ProofOffers(ctx context.Context) ([]ProofOffer, error) {
	var out []ProofOffer
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		_, ps, err := n.Lookup(r)
		if err != nil {
			return err
		}
		st, err := readProofs(r, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		for _, p := range ps {
			x, ok := st.Offered[appmail.HexFP(p.Fingerprint)]
			k, valid := walletOfHex(x.Wallet)
			if !ok || !valid {
				continue
			}
			out = append(out, ProofOffer{Name: p.Name, WalletKey: k, From: time.Unix(x.From, 0).UTC(), Until: time.Unix(x.Until, 0).UTC(),
				ReceivedAt: time.Unix(x.ReceivedAt, 0).UTC(), Statement: x.Statement, Key: x.Key})
		}
		return nil
	})
	slices.SortFunc(out, func(a, b ProofOffer) int { return strings.Compare(a.Name, b.Name) })
	return out, err
}

// ErrNoOffer: the party offers no newer wallet proof.
var ErrNoOffer = errors.New("no newer wallet proof of that party waits for you")

// DropOffer removes the offer of a party, taken or not, if it is still the one
// with that statement.
func (n Service) DropOffer(ctx context.Context, name string, statement []byte) error {
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		p, err := appmail.ActiveNamed(ps, name)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		x, ok := st.Offered[appmail.HexFP(p.Fingerprint)]
		if !ok || !slices.Equal(x.Statement, statement) {
			return ErrNoOffer
		}
		delete(st.Offered, appmail.HexFP(p.Fingerprint))
		return writeJSON(w, proofsRef, st)
	})
}

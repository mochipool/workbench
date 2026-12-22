// Package freshproof is the wallet proofs between two enrolled parties: the fresh one
// that either side may ask for (ADR 0016 decision 5; SPO-Xparty-INV-101 to INV-104),
// and a newer standing one, offered, asked for or revoked (SPO-Xmail-IF-010, IF-011,
// IF-061, IF-062). Of a fresh proof:
//
//	AskProof           draws a nonce, stores the challenge, queues it
//	(peer) Take        lists it for the operator; nothing is signed by itself
//	(peer) AnswerProof checks the answer as the verifier will, queues it
//	Take               verifies it against the stored challenge, once
//
// What comes out is a label for a human. No code reads it to decide what a peer
// may do.
package freshproof

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// Service is the wallet proofs of this device and its peers.
type Service struct {
	appmail.Intake
	Proofs ProofKit
	// Tip gives the slot a script's time bounds are checked at; nil when no tip is known.
	Tip chainport.TipReader
}

func readJSON(r ports.NamedReader, ref ports.NamedRef, v any) error {
	b, err := r.Get(ref)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("the %s record is corrupt: %w", ref.Kind, err)
	}
	return nil
}

func writeJSON(w ports.NamedWriter, ref ports.NamedRef, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.Put(ref, b)
}

var proofsRef = ports.NamedRef{Name: "state", Kind: ports.PeerProofs}

// ProofKit is what the wallet proof needs beside the party ports.
type ProofKit struct {
	// Nonce draws 32 random bytes.
	Nonce func() ([walletproof.NonceSize]byte, error)
	// CheckKey is the cold-key rule for a signing key (parties.ProofCheck.CheckKey).
	CheckKey func(ctx context.Context, k party.WalletKey) error
	// Magic is the workspace's network magic; every challenge names it.
	Magic uint32
	// Binding is the whole check of a binding offered for the party with that
	// fingerprint (parties.ProofCheck.CheckOffer). Nil refuses every offer.
	Binding func(ctx context.Context, statement, key []byte, fp party.Fingerprint, existing []party.Party, now time.Time) (party.WalletProof, error)
}

// Errors of the wallet proof.
var (
	// ErrNoProofKit: this Node was wired without what wallet proofs need.
	ErrNoProofKit = errors.New("wallet proofs are not available here: no random source or no key check")
	// ErrNoChallenge: no challenge of that party waits for an answer.
	ErrNoChallenge = errors.New("no wallet proof challenge of that party waits for an answer (it may have run out)")
	// ErrUnasked: an answer came to a challenge that this machine did not send to
	// that party, that was answered already, or that a later one replaced.
	ErrUnasked = errors.New("the wallet proof answers no open challenge of this machine")
	// ErrChallengeChanged: the party sent another challenge since the one shown.
	ErrChallengeChanged = errors.New("the party sent another challenge in the meantime: look at it again")
)

func (k ProofKit) ready() error {
	if k.Nonce == nil || k.CheckKey == nil || k.Magic == 0 {
		return ErrNoProofKit
	}
	return nil
}

// storedChallenge is a challenge as kept, with both devices: one made for an
// identity that a rotation replaced is not that of the current one.
type storedChallenge struct {
	Network    uint32 `json:"network"`
	Nonce      string `json:"nonce"`
	Verifier   string `json:"verifier"`
	Device     string `json:"device"`
	From       int64  `json:"from"`
	Until      int64  `json:"until"`
	ReceivedAt int64  `json:"receivedAt,omitempty"`
	Via        string `json:"via,omitempty"`
}

type storedSignature struct {
	Statement []byte `json:"statement"`
	Key       []byte `json:"key"`
}

// storedProof is an answer that verified, with what is needed to verify it
// again: the signatures are verified on every read. Of the result only the
// verdict on a native script is kept, with a hash of what was judged, so that a
// list does not judge a peer's script again each time (SPO-Xparty-INV-106).
type storedProof struct {
	Challenge  storedChallenge   `json:"challenge"`
	Script     bool              `json:"script,omitempty"`
	Wallet     string            `json:"wallet"`
	Address    []byte            `json:"address,omitempty"`
	Language   uint8             `json:"language,omitempty"`
	ScriptCBOR []byte            `json:"scriptBytes,omitempty"`
	Claim      uint8             `json:"claim,omitempty"`
	Signatures []storedSignature `json:"signatures,omitempty"`
	AcceptedAt int64             `json:"acceptedAt"`
	Slot       uint64            `json:"slot,omitempty"`
	SlotKnown  bool              `json:"slotKnown,omitempty"`
	Verdict    *storedVerdict    `json:"verdict,omitempty"`
}

type storedVerdict struct {
	Of       []byte `json:"of"`
	Standing uint8  `json:"standing"`
	Needed   int    `json:"needed,omitempty"`
	Why      string `json:"why,omitempty"`
}

func (v *storedVerdict) verdict() *peerproof.Verdict {
	if v == nil || len(v.Of) != 32 {
		return nil
	}
	return &peerproof.Verdict{Of: [32]byte(v.Of), Standing: peerproof.Standing(v.Standing), Needed: v.Needed, Why: v.Why}
}

// proofState is the record. Each map has at most one entry for an enrolled
// party, keyed by its fingerprint, so what peers send cannot make it grow.
type proofState struct {
	Asked    map[string]storedChallenge `json:"asked,omitempty"`
	Received map[string]storedChallenge `json:"received,omitempty"`
	Accepted map[string]storedProof     `json:"accepted,omitempty"`
	// Offered is the newer binding a party offers for its device, until the
	// operator takes or drops it (SPO-Xmail-IF-010).
	Offered map[string]storedOffer `json:"offered,omitempty"`
	// RenewalAsked are this operator's questions for a newer binding, and
	// RenewalWanted those of the parties to this one (SPO-Xmail-IF-062).
	RenewalAsked  map[string]storedRenewal `json:"renewalAsked,omitempty"`
	RenewalWanted map[string]storedRenewal `json:"renewalWanted,omitempty"`
}

// readProofs reads the record and drops the entries of parties that are gone or
// revoked and the challenges that ran out.
func readProofs(r ports.NamedReader, ps []party.Party, now time.Time) (proofState, error) {
	var st proofState
	if err := readJSON(r, proofsRef, &st); err != nil {
		return st, err
	}
	live := map[string]bool{}
	for _, p := range ps {
		live[appmail.HexFP(p.Fingerprint)] = p.Active()
	}
	for _, m := range []*map[string]storedChallenge{&st.Asked, &st.Received} {
		if *m == nil {
			*m = map[string]storedChallenge{}
		}
		for k, c := range *m {
			if !live[k] || now.Unix() > c.Until {
				delete(*m, k)
			}
		}
	}
	if st.Accepted == nil {
		st.Accepted = map[string]storedProof{}
	}
	for k := range st.Accepted {
		if !live[k] {
			delete(st.Accepted, k)
		}
	}
	if st.Offered == nil {
		st.Offered = map[string]storedOffer{}
	}
	for k, o := range st.Offered {
		if !live[k] || now.Unix() > o.Until {
			delete(st.Offered, k)
		}
	}
	for _, m := range []*map[string]storedRenewal{&st.RenewalAsked, &st.RenewalWanted} {
		if *m == nil {
			*m = map[string]storedRenewal{}
		}
		for k, q := range *m {
			if !live[k] || now.Unix() > q.At+int64(renewalTTL/time.Second) {
				delete(*m, k)
			}
		}
	}
	return st, nil
}

func storeChallenge(c walletproof.Challenge) storedChallenge {
	return storedChallenge{Network: c.Network, Nonce: hex.EncodeToString(c.Nonce[:]), Verifier: appmail.HexFP(c.Verifier), Device: appmail.HexFP(c.Device), From: c.From, Until: c.Until}
}

func (s storedChallenge) challenge() (walletproof.Challenge, error) {
	c := walletproof.Challenge{Network: s.Network, From: s.From, Until: s.Until}
	n, err := hex.DecodeString(s.Nonce)
	if err != nil || len(n) != len(c.Nonce) {
		return c, errors.New("the stored challenge is damaged")
	}
	copy(c.Nonce[:], n)
	if c.Verifier, err = appmail.FPOfHex(s.Verifier); err != nil {
		return c, err
	}
	if c.Device, err = appmail.FPOfHex(s.Device); err != nil {
		return c, err
	}
	return c, c.Validate()
}

func (s storedProof) answer(c walletproof.Challenge) (party.ProofAnswer, error) {
	a := party.ProofAnswer{Nonce: c.Nonce, IsScript: s.Script, Address: s.Address, Language: s.Language, Script: s.ScriptCBOR, Claim: party.KeyClaim(s.Claim)}
	w, err := hex.DecodeString(s.Wallet)
	if err != nil || len(w) != len(a.Wallet) {
		return a, errors.New("the stored wallet proof is damaged")
	}
	copy(a.Wallet[:], w)
	for _, g := range s.Signatures {
		a.Signatures = append(a.Signatures, party.ProofSignature(g))
	}
	return a, nil
}

// AskProof sends the party a challenge that it may answer for lifetime (0 is
// walletproof.DefaultChallengeSeconds). A party has one open challenge: asking
// again replaces it, and an answer to the earlier one is refused.
//
// spec: SPO-Xparty-INV-101
func (n Service) AskProof(ctx context.Context, name string, lifetime time.Duration) (walletproof.Challenge, error) {
	if err := n.Proofs.ready(); err != nil {
		return walletproof.Challenge{}, err
	}
	if lifetime == 0 {
		lifetime = time.Duration(walletproof.DefaultChallengeSeconds) * time.Second
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return walletproof.Challenge{}, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	self := local.Identity().Fingerprint()
	c := walletproof.Challenge{Network: n.Proofs.Magic, Verifier: self, From: now.Unix(), Until: now.Add(lifetime).Unix()}
	if c.Nonce, err = n.Proofs.Nonce(); err != nil {
		return walletproof.Challenge{}, err
	}
	err = n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		p, err := appmail.ActiveNamed(ps, name)
		if err != nil {
			return err
		}
		c.Device = p.Fingerprint
		if err := c.Validate(); err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		st.Asked[appmail.HexFP(p.Fingerprint)] = storeChallenge(c)
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if err := n.sendProof(w, local, p, party.ProofChallenge{Nonce: c.Nonce, From: c.From, Until: c.Until}, now, c.Until); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "proof-asked"}
		ev.Peer, ev.Detail = p.Fingerprint.String(), p.Name
		return partylog.Append(w, ev)
	})
	return c, err
}

// sendProof seals a body to the party and queues it until the window ends.
func (n Service) sendProof(w ports.NamedWriter, local partyport.LocalIdentity, to party.Party, b party.Body, now time.Time, until int64) error {
	exp := time.Unix(until, 0).UTC()
	env, id, err := local.Seal(to.Identity, b, now, exp)
	if err != nil {
		return err
	}
	return n.Queue(w, now, local.Identity().Fingerprint(), mail.OutItem{ID: appmail.HexID(id), To: appmail.HexFP(to.Fingerprint), Type: string(b.Type()), Expires: exp.Unix(), Envelope: env})
}

// onProofChallenge lists the challenge for the operator, replacing an earlier
// one of the same party. The devices are the envelope's: the sender asks, this
// machine is asked.
func (n Service) onProofChallenge(ctx context.Context, o partyport.OpenedEnvelope, m party.ProofChallenge, via envelopeport.TransportKind, now time.Time) error {
	return n.Store.Update(ctx, func(w ports.NamedWriter) error {
		self, err := n.Identity(w)
		if err != nil {
			return err
		}
		c := walletproof.Challenge{Network: n.Proofs.Magic, Nonce: m.Nonce, Verifier: o.Sender().Fingerprint, Device: self, From: m.From, Until: m.Until}
		if err := c.Validate(); err != nil {
			return appmail.Refused(err)
		}
		if err := c.OpenAt(now.Unix()); err != nil {
			return appmail.Refused(err)
		}
		if err := n.Accept(w, o, now, "asks for a wallet proof: nothing is signed until you answer it"); err != nil {
			return err
		}
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		sc := storeChallenge(c)
		sc.ReceivedAt, sc.Via = now.Unix(), via.String()
		st.Received[appmail.HexFP(c.Verifier)] = sc
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "proof-challenge-received"}
		ev.Peer, ev.Detail = c.Verifier.String(), "via "+via.String()+"; nothing is signed until you answer it"
		return partylog.Append(w, ev)
	})
}

// askedOf is the open challenge this machine sent to the party.
func (n Service) askedOf(r ports.NamedReader, peer party.Fingerprint, now time.Time) (walletproof.Challenge, proofState, []party.Party, error) {
	_, ps, err := n.Lookup(r)
	if err != nil {
		return walletproof.Challenge{}, proofState{}, nil, err
	}
	st, err := readProofs(r, ps, now)
	if err != nil {
		return walletproof.Challenge{}, st, ps, err
	}
	self, err := n.Identity(r)
	if err != nil {
		return walletproof.Challenge{}, st, ps, err
	}
	sc, ok := st.Asked[appmail.HexFP(peer)]
	if !ok {
		return walletproof.Challenge{}, st, ps, appmail.Refused(ErrUnasked)
	}
	c, err := sc.challenge()
	if err != nil {
		return c, st, ps, err
	}
	if c.Verifier != self || c.Device != peer {
		return c, st, ps, appmail.Refused(ErrUnasked) // asked by, or of, an identity since replaced
	}
	return c, st, ps, nil
}

// onProofAnswer verifies an answer against the challenge stored for its sender
// and stores it. A challenge takes one answer: it is removed in the same
// transaction, so an answer sent again under a new message id is refused too.
//
// spec: SPO-Xparty-INV-101, SPO-Xparty-INV-104, SPO-Xparty-PRE-101
func (n Service) onProofAnswer(ctx context.Context, o partyport.OpenedEnvelope, m party.ProofAnswer, now time.Time) (string, error) {
	if err := n.Proofs.ready(); err != nil {
		return "", appmail.Refused(err)
	}
	from := o.Sender().Fingerprint
	var c walletproof.Challenge
	if err := n.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		c, _, _, err = n.askedOf(r, from, now)
		return err
	}); err != nil {
		return "", err
	}
	if m.Nonce != c.Nonce {
		return "", appmail.Refused(ErrUnasked)
	}
	slot := n.proofSlot(ctx, m)
	got, err := n.assess(ctx, c, m, now, slot)
	if err != nil {
		return "", appmail.Refused(err)
	}
	return "proof-" + got.effect(), n.Store.Update(ctx, func(w ports.NamedWriter) error {
		again, st, ps, err := n.askedOf(w, from, now)
		if err != nil {
			return err
		}
		if again != c {
			return appmail.Refused(ErrUnasked)
		}
		for _, k := range got.Signers {
			if peerproof.IsPoolID(party.WalletKey(k), ps) {
				return appmail.Refused(fmt.Errorf("%w: it is the id of a pool named in a scope", peerproof.ErrColdKey))
			}
		}
		if err := n.Accept(w, o, now, got.StandingText()); err != nil {
			return err
		}
		p := storedProof{Challenge: storeChallenge(c), Script: m.IsScript, Wallet: hex.EncodeToString(m.Wallet[:]), Address: m.Address, Language: m.Language,
			ScriptCBOR: m.Script, Claim: uint8(m.Claim), AcceptedAt: now.Unix(), Slot: slot.Slot, SlotKnown: slot.Known}
		for _, g := range m.Signatures {
			p.Signatures = append(p.Signatures, storedSignature(g))
		}
		if v := got.Judged; v != nil {
			p.Verdict = &storedVerdict{Of: v.Of[:], Standing: uint8(v.Standing), Needed: v.Needed, Why: v.Why}
		}
		delete(st.Asked, appmail.HexFP(from))
		st.Accepted[appmail.HexFP(from)] = p
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "proof-" + got.effect()}
		ev.Peer, ev.Detail = from.String(), got.Wallet.String()+"; "+got.StandingText()
		return partylog.Append(w, ev)
	})
}

// proofSlot is the slot a script's time bounds are checked at: the chain tip's.
// The slot counted from the genesis is not used, because it is wrong on a network
// that had slots of another length; without a tip the slot is not known, and a
// time-locked script is not proven.
func (n Service) proofSlot(ctx context.Context, m party.ProofAnswer) peerproof.SlotReading {
	if len(m.Script) == 0 || m.Language != 0 || n.Tip == nil {
		return peerproof.SlotReading{}
	}
	t, err := n.Tip.Tip(ctx)
	if err != nil {
		return peerproof.SlotReading{}
	}
	return peerproof.SlotReading{Slot: t.Slot, Known: true}
}

type assessed struct{ peerproof.Assessment }

func (a assessed) effect() string {
	switch a.Standing {
	case peerproof.StandingProven:
		return "accepted"
	case peerproof.StandingPartial:
		return "partial"
	}
	return "unproven"
}

// assess is peerproof.Assess and the cold-key rule for every key that signed.
func (n Service) assess(ctx context.Context, c walletproof.Challenge, a party.ProofAnswer, now time.Time, slot peerproof.SlotReading) (assessed, error) {
	got, err := peerproof.Assess(c, a, now.Unix(), slot, int(txview.NetworkIDOf(n.Proofs.Magic)))
	if err != nil {
		return assessed{}, err
	}
	for _, k := range got.Signers {
		if err := n.Proofs.CheckKey(ctx, party.WalletKey(k)); err != nil {
			return assessed{}, err
		}
	}
	return assessed{got}, nil
}

// ProofRequest is a challenge that waits for this operator.
type ProofRequest struct {
	Name       string // the local name of the party that asks
	Challenge  walletproof.Challenge
	ReceivedAt time.Time
	Via        string
}

// ProofRequests lists the challenges that wait for an answer.
//
// spec: SPO-Xparty-INV-101
func (n Service) ProofRequests(ctx context.Context) ([]ProofRequest, error) {
	var out []ProofRequest
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		_, ps, err := n.Lookup(r)
		if err != nil {
			return err
		}
		st, err := readProofs(r, ps, n.Clock.Now())
		if err != nil || len(st.Received) == 0 {
			return err
		}
		self, err := n.Identity(r)
		if err != nil {
			return err
		}
		for _, p := range ps {
			sc, ok := st.Received[appmail.HexFP(p.Fingerprint)]
			if !ok || !p.Active() {
				continue
			}
			c, err := sc.challenge()
			if err != nil {
				return err
			}
			if c.Device != self || c.Verifier != p.Fingerprint {
				continue // asked of an identity since replaced
			}
			out = append(out, ProofRequest{Name: p.Name, Challenge: c, ReceivedAt: time.Unix(sc.ReceivedAt, 0).UTC(), Via: sc.Via})
		}
		return nil
	})
	return out, err
}

// ProofRequestOf is the challenge of one party.
func (n Service) ProofRequestOf(ctx context.Context, name string) (ProofRequest, error) {
	all, err := n.ProofRequests(ctx)
	if err != nil {
		return ProofRequest{}, err
	}
	for _, r := range all {
		if r.Name == name {
			return r, nil
		}
	}
	return ProofRequest{}, ErrNoChallenge
}

// InspectProof says what the party that asked will see for an answer, without
// sending it: the same check on this machine's clock and chain view.
func (n Service) InspectProof(ctx context.Context, r ProofRequest, a party.ProofAnswer) (peerproof.Assessment, error) {
	if err := n.Proofs.ready(); err != nil {
		return peerproof.Assessment{}, err
	}
	got, err := n.assess(ctx, r.Challenge, a, n.Clock.Now(), n.proofSlot(ctx, a))
	return got.Assessment, err
}

// AnswerProof checks the answer to the challenge the operator looked at, and
// queues it. The challenge is then settled. Nothing that the verifier would
// refuse is sent.
//
// spec: SPO-Xparty-INV-101
func (n Service) AnswerProof(ctx context.Context, r ProofRequest, a party.ProofAnswer) (peerproof.Assessment, error) {
	got, err := n.InspectProof(ctx, r, a)
	if err != nil {
		return got, err
	}
	local, err := n.Kit.Local(ctx)
	if err != nil {
		return got, err
	}
	defer local.Destroy()
	now := n.Clock.Now()
	return got, n.Store.Update(ctx, func(w ports.NamedWriter) error {
		_, ps, err := n.Lookup(w)
		if err != nil {
			return err
		}
		p, err := appmail.ActiveNamed(ps, r.Name)
		if err != nil {
			return err
		}
		st, err := readProofs(w, ps, now)
		if err != nil {
			return err
		}
		sc, ok := st.Received[appmail.HexFP(p.Fingerprint)]
		if !ok {
			return ErrNoChallenge
		}
		if c, err := sc.challenge(); err != nil || c != r.Challenge {
			return ErrChallengeChanged
		}
		delete(st.Received, appmail.HexFP(p.Fingerprint))
		if err := writeJSON(w, proofsRef, st); err != nil {
			return err
		}
		if err := n.sendProof(w, local, p, a, now, r.Challenge.Until); err != nil {
			return err
		}
		ev := party.Event{At: now, Kind: "proof-answered"}
		ev.Peer, ev.Detail = p.Fingerprint.String(), p.Name+"; "+got.Wallet.String()
		return partylog.Append(w, ev)
	})
}

// PeerProof is the latest answer of a party, verified again when it was read.
type PeerProof struct {
	peerproof.Assessment
	// At is when the answer was verified, on this machine's clock: the proof says
	// that the key was held then, and nothing about later.
	At time.Time
	// Damaged says why the stored answer no longer verifies; the Assessment is then
	// empty and proves nothing.
	Damaged string
	// Revoked is when the wallet key, or with RevokedByDevice the device, withdrew
	// what was said, zero if neither did.
	Revoked         time.Time
	RevokedByDevice bool
}

// PeerProofs is the latest answer of each active party, by fingerprint, and the
// parties that have not answered yet, with the end of the window.
//
// spec: SPO-Xparty-INV-104
func (n Service) PeerProofs(ctx context.Context) (map[party.Fingerprint]PeerProof, map[party.Fingerprint]time.Time, error) {
	out, waiting := map[party.Fingerprint]PeerProof{}, map[party.Fingerprint]time.Time{}
	err := n.Store.View(ctx, func(r ports.NamedReader) error {
		_, ps, err := n.Lookup(r)
		if err != nil {
			return err
		}
		st, err := readProofs(r, ps, n.Clock.Now())
		if err != nil {
			return err
		}
		rv, err := parties.ReadRevokes(r)
		if err != nil {
			return err
		}
		for _, p := range ps {
			key := appmail.HexFP(p.Fingerprint)
			if c, ok := st.Asked[key]; ok {
				waiting[p.Fingerprint] = time.Unix(c.Until, 0).UTC()
			}
			if s, ok := st.Accepted[key]; ok {
				got := s.reverify(p.Fingerprint)
				if got.Damaged == "" {
					// a proof given at one moment, as a binding that starts there; for a
					// script no wallet key fits, and only the device's own revoke counts
					k, _ := s.walletKey()
					gone, _ := rv.Revoked(party.WalletProof{WalletKey: k, Device: p.Fingerprint, From: s.AcceptedAt, Until: s.AcceptedAt})
					got.Revoked, got.RevokedByDevice = gone.At, gone.ByDevice
				}
				out[p.Fingerprint] = got
			}
		}
		return nil
	})
	return out, waiting, err
}

// reverify runs the whole check again as of the time and slot it was accepted.
func (s storedProof) reverify(peer party.Fingerprint) PeerProof {
	at := time.Unix(s.AcceptedAt, 0).UTC()
	c, err := s.Challenge.challenge()
	if err != nil {
		return PeerProof{At: at, Damaged: err.Error()}
	}
	if c.Device != peer {
		return PeerProof{At: at, Damaged: "the stored answer is of another device"}
	}
	a, err := s.answer(c)
	if err != nil {
		return PeerProof{At: at, Damaged: err.Error()}
	}
	got, err := peerproof.AssessKept(c, a, s.AcceptedAt, peerproof.SlotReading{Slot: s.Slot, Known: s.SlotKnown}, peerproof.NetworkAny, s.Verdict.verdict())
	if err != nil {
		return PeerProof{At: at, Damaged: err.Error()}
	}
	return PeerProof{Assessment: got, At: at}
}

// SameWallet reports that two proofs name one credential.
func SameWallet(a peerproof.Assessment, k party.WalletKey) bool {
	return !a.Wallet.Script && bytes.Equal(a.Wallet.Hash[:], k[:])
}

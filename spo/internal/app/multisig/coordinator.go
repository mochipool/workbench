package multisig

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// Coordinator is the party that builds a transaction and collects the
// signatures.
type Coordinator struct {
	Node
	// TxIDs recomputes the body hash of a stored body: it is never trusted.
	TxIDs txport.TxIDCalculator
	// NetworkMagic is the workspace's network, put in every request.
	NetworkMagic uint32
	// MaxTxSize is the protocol's maxTxSize; zero takes the upper bound
	// party.DefaultMaxTxSize. The body and its auxiliary data together may not
	// exceed it, which is checked before a request is sealed
	// (SPO-Xparty-INV-008).
	MaxTxSize int
	// Complete runs the use case that assembles and submits (or queues) a
	// complete collection: for a pool registration, RegisterPool.Run on the
	// stored collection (SPO-Xparty-OUT-005). It is a callback so that this
	// package does not depend on the pool use cases; nil leaves a complete
	// collection for the operator to finish.
	Complete func(ctx context.Context, ref CollectionRef) (Completion, error)
	// History returns the recorded roles of a key identity (keyport.RoleHistoryOf
	// over the workspace's index until the role-history record exists). A request
	// for a key identity that was ever recorded in a cold role is not created for
	// a network transport, whatever role the slot names (ADR 0010 decision 3).
	// nil checks the role of the slot only.
	History func(ctx context.Context, id identity.Ref) (custody.RoleHistory, bool, error)
}

// Completion is what Complete reports.
type Completion struct {
	Submitted bool
	TxID      chain.TxID
}

// Refusals of the coordinator.
var (
	// ErrColdKeyOverNetwork is SPO-Xparty-PRE-004: a request for a pool cold
	// key is not created for a network transport.
	ErrColdKeyOverNetwork = errors.New("a request for a pool cold key is not sent over a network transport")
	// ErrUnassigned: the slot has no remote party (a revoked party's slot).
	ErrUnassigned = errors.New("the slot is assigned to no party")
	// ErrNotSigner is SPO-Xparty-PRE-003: the slot's party is not an active
	// enrolled signer for the pools the body concerns.
	ErrNotSigner = errors.New("the slot's party is not an active enrolled signer for the pool")
	// ErrUndisplayable: the body has a part a remote signer is not shown, so
	// it would refuse it (SPO-Xparty-PR-002): the coordinator does not send it.
	ErrUndisplayable = errors.New("the body has a part that cannot be displayed in full")
	// ErrNotOpen: the collection is not OpenIncomplete (SPO-Xparty-INV-015).
	ErrNotOpen = errors.New("the collection is not open and incomplete")
	// ErrBodyHash is SPO-Xparty-INV-020: the stored body does not hash to
	// its id.
	ErrBodyHash = errors.New("the stored body does not hash to the collection's body id")
	// ErrCollectionExists: a standalone collection of that name is stored.
	ErrCollectionExists = errors.New("a witness collection of that name already exists")
	// ErrPoolOfThatName: a stored pool has the name.
	ErrPoolOfThatName = errors.New("a pool of that name is stored here: give the collection another name")
)

// bodyOf returns the body map of a collection's transaction, checks that its
// hash is the id every witness is made over (SPO-Xparty-INV-020), and decodes
// it with the signer's own viewer: the coordinator never sends a body that a
// signer, running the same decoder and the same rules, would refuse to
// display. It also returns the auxiliary data the request must carry.
func (c Coordinator) bodyOf(coll signing.Session) ([]byte, txview.TxView, []byte, error) {
	body, err := c.Viewer.BodyOf(coll.Body.CBOR)
	if err != nil {
		return nil, txview.TxView{}, nil, err
	}
	if signing.BodyID(body) != coll.Body.ID {
		return nil, txview.TxView{}, nil, ErrBodyHash
	}
	v, err := c.Viewer.View(body)
	if err != nil {
		return nil, txview.TxView{}, nil, err
	}
	if u := v.Undisplayable(); len(u) > 0 {
		return nil, txview.TxView{}, nil, fmt.Errorf("%w: %s", ErrUndisplayable, strings.Join(u, "; "))
	}
	if err := v.CheckNetwork(txview.NetworkIDOf(c.NetworkMagic)); err != nil {
		return nil, txview.TxView{}, nil, err
	}
	aux, err := c.Viewer.AuxOf(coll.Body.CBOR)
	if err != nil {
		return nil, txview.TxView{}, nil, err
	}
	if err := signing.CheckAuxData(v, aux); err != nil {
		return nil, txview.TxView{}, nil, err
	}
	limit := party.DefaultMaxTxSize
	if c.MaxTxSize > 0 {
		limit = min(c.MaxTxSize, limit)
	}
	if err := party.CheckTxSize(len(body), len(aux), limit); err != nil {
		return nil, txview.TxView{}, nil, err
	}
	if len(aux) > 0 {
		if _, err := c.Viewer.ViewAux(aux); err != nil {
			return nil, txview.TxView{}, nil, err
		}
	}
	return body, v, aux, nil
}

// ErrSharedByFile: the transaction of a shared wallet is not one that its members are
// asked for over a session; its slots are signed by witness file.
var ErrSharedByFile = errors.New("this transaction of a shared wallet is signed by witness file, not over a session")

// memberRule holds a collection whose slots are the members of a shared wallet
// (Session.Needed) against the rule that each member's device applies: the body is a
// payment, a delegation, a withdrawal of the rewards or a deregistration of the one
// wallet whose script it carries, and nothing else (party.SharedBodyOf). What its
// inputs are this side does not check; the member's own provider does. A body that the
// rule refuses is not sent to anybody: its slots are signed by file.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-INV-609
func (c Coordinator) memberRule(coll signing.Session, view txview.TxView, need signing.Required) error {
	if coll.Needed == 0 {
		return nil
	}
	h, ok := need.OneScript()
	if !ok {
		return fmt.Errorf("%w: it carries no single script", ErrSharedByFile)
	}
	addr, err := party.StakedScriptAddress(h, txview.NetworkIDOf(c.NetworkMagic))
	if err != nil {
		return err
	}
	if _, why := party.SharedBodyOf(view, party.SharedWallet{Name: "that is spent", Address: addr, Script: h}); len(why) > 0 {
		return fmt.Errorf("%w: %s", ErrSharedByFile, why[0])
	}
	return nil
}

// assignable is SPO-Xparty-PRE-003 for one slot: a slot whose key a remote
// party holds names an active enrolled signer. What we ask of a signer is
// limited by the slot assignment and by the signer's own checks; the Scope
// recorded for a party is what it may ask of us (SPO-Xparty-INV-010) and is
// not read here.
func assignable(ps []party.Party, s signing.Slot) (party.Party, error) {
	if !s.Assigned() {
		return party.Party{}, fmt.Errorf("%w: %s", ErrUnassigned, s.Name)
	}
	for _, p := range ps {
		if p.Fingerprint != s.PartyFingerprint {
			continue
		}
		if !p.Active() || !p.HasRole(party.RoleSigner) {
			return party.Party{}, fmt.Errorf("%w: %s is %s, roles %v", ErrNotSigner, p.Name, p.State, p.Roles)
		}
		return p, nil
	}
	return party.Party{}, fmt.Errorf("%w: the party %s is not enrolled", ErrNotSigner, s.PartyFingerprint)
}

// ---- opening ------------------------------------------------------------------

// OpenRequest is a prepared transaction of any use case, ready to be signed
// by several parties (SPO-Xparty-INV-013): the final body, one slot per
// signature, and the signer plan for the slots this machine signs.
type OpenRequest struct {
	// Name of the collection: letters, digits, '-', '_' and single dots.
	Name string
	Body txbuild.TxBody
	TTL  uint64
	// Slots in order, none filled. A remote slot names its party.
	Slots []signing.Slot
	// Local signs the slots whose holder this machine has; they are filled
	// through the same verification a remote response takes. A Prepared
	// with no slots is fine when every slot is remote.
	Local txflow.Prepared
	// ByFile lets a slot be open that no party is assigned to: its signature comes
	// as a witness file, or a party is assigned later.
	ByFile bool
	// About is what is kept beside the collection to send it later.
	About signing.Collected
}

// Open stores a new standalone collection, fills the local slots, and starts
// tracking it. It refuses a remote slot whose party is not an active
// enrolled signer (SPO-Xparty-PRE-003) and a body that does not hash to its
// id or that a signer could not display.
//
// spec: SPO-Xparty-PRE-003, SPO-Xparty-INV-012, SPO-Xparty-INV-013, SPO-Xparty-OUT-004, SPO-Xparty-PRE-301
func (c Coordinator) Open(ctx context.Context, req OpenRequest) (CollectionRef, error) {
	ref := CollectionRef{Kind: KindStandalone, Name: req.Name}
	if _, err := c.collectionRef(ref); err != nil {
		return ref, err
	}
	if err := (ports.NamedRef{Name: req.Name, Kind: ports.MultisigCollection}).Validate(); err != nil {
		return ref, err
	}
	if id, err := c.TxIDs.TransactionID(req.Body.CBOR); err != nil || id != req.Body.ID {
		return ref, fmt.Errorf("%w: the body does not hash to its id", ErrBodyHash)
	}
	now := c.Clock.Now()
	slotNow, err := c.Chain.Slot(ctx, now)
	if err != nil {
		return ref, err
	}
	need, err := signings.Required(c.Viewer, req.Body.CBOR)
	if err != nil {
		return ref, err
	}
	// The local witnesses are made before the transaction: a vault or a
	// device is not touched while the store is locked.
	sws, err := req.Local.Sign(ctx, req.Body)
	if err != nil {
		return ref, err
	}
	err = c.Store.Update(ctx, func(w ports.NamedWriter) error {
		sref, _ := c.collectionRef(ref)
		if ok, err := w.Exists(sref); err != nil {
			return err
		} else if ok {
			return ErrCollectionExists
		}
		// One word names a pool or a collection wherever signatures are asked for.
		if ok, err := w.Exists(ports.NamedRef{Name: req.Name, Kind: ports.PoolDescriptor}); err != nil {
			return err
		} else if ok {
			return ErrPoolOfThatName
		}
		coll, err := signing.Open(signing.Session{ID: uint64(now.Unix()), Type: signing.GenericTransaction, TTL: req.TTL,
			Body: req.Body, Slots: req.Slots, Needed: req.About.Needed}, need)
		if err != nil {
			return err
		}
		_, _, _, err = c.bodyOf(coll)
		if err != nil {
			return err
		}
		_, ps, err := c.loadParties(w)
		if err != nil {
			return err
		}
		// A slot no local witness fills is answered by a co-signer: it must
		// name an active enrolled signer (SPO-Xparty-PRE-003).
		localDone := map[string]bool{}
		for _, sw := range sws {
			localDone[sw.Slot.Label] = true
		}
		for _, s := range coll.Slots {
			if !localDone[s.Name] && (s.Assigned() || !req.ByFile) {
				if _, err := assignable(ps, s); err != nil {
					return err
				}
			}
		}
		for _, sw := range sws {
			if coll.Enough() {
				break
			}
			if coll, err = coll.Fill(signing.Fill{Slot: sw.Slot.Label, Witness: sw.Witness, ExpectVersion: coll.Version}, slotNow); err != nil {
				return err
			}
		}
		l := loaded{ref: ref, coll: coll, about: &req.About}
		if err := c.saveCollection(w, l); err != nil {
			return err
		}
		st, err := readCoord(w)
		if err != nil {
			return err
		}
		id := collectionID(ref, coll)
		st.Track(hexColl(id), ref)
		if err := writeJSON(w, coordRef, st); err != nil {
			return err
		}
		return appendEvent(w, eventOf(now, "collection-opened", hexColl(id), 0, coll.Body.ID))
	})
	return ref, err
}

// notOpen is the refusal of a session that takes no signature in its state.
func notOpen(s signing.Session, st signing.State) error {
	if st == signing.OpenComplete && s.Enough() {
		return fmt.Errorf("%w (%d). Send it", signing.ErrEnough, s.Needed)
	}
	return fmt.Errorf("%w: it is %s", ErrNotOpen, st)
}

// ---- requesting ---------------------------------------------------------------

// RequestInput names the collection to ask signatures for.
type RequestInput struct {
	Ref CollectionRef
	// Purpose is shown to the signer as the coordinator's claim, apart from
	// what the signer decodes itself (SPO-Xparty-INV-011).
	Purpose string
	// Renew sends a new request for a slot that already has one outstanding.
	// The old request's response is refused as stale (SPO-Xparty-PRE-005).
	Renew bool
}

// SlotStatus is what RequestSignatures did for one slot.
type SlotStatus string

// The statuses.
const (
	SlotRequested        SlotStatus = "requested"
	SlotAlreadyRequested SlotStatus = "already-requested"
	// SlotByFile: the open slot of a cold key that no party holds: no request is made
	// for it, by any transport, and its witness file is signed instead.
	SlotByFile  SlotStatus = "by-file"
	SlotFilled  SlotStatus = "filled"
	SlotLocal   SlotStatus = "local" // the key is on this machine: not for a request
	SlotRefused SlotStatus = "refused"
)

// SlotResult is the outcome for one slot. Err explains a refusal.
type SlotResult struct {
	Slot   int
	Name   string
	Party  party.Fingerprint // the co-signer the slot is assigned to; zero when none
	Status SlotStatus
	Err    error
}

// RequestSignatures builds one SigningRequest per unfilled slot assigned to
// an enrolled signer, seals it, stores it with the record of which request
// was last sent for the slot, and hands the outbox to the transport. The
// requests exist in the store before any is sent: a transport that cannot
// reach the signer now loses nothing (SPO-Xparty-SEC-003).
//
// A request for a pool cold key is refused for a network transport before it
// is sealed (SPO-Xparty-PRE-004); the file transport carries it.
//
// spec: SPO-Xparty-PRE-003, SPO-Xparty-PRE-004, SPO-Xparty-INV-009, SPO-Xparty-INV-012, SPO-Xparty-INV-013, SPO-Xparty-INV-020, SPO-Xparty-OUT-004, SPO-Xparty-SEC-002
func (c Coordinator) RequestSignatures(ctx context.Context, in RequestInput, tr Transport) ([]SlotResult, error) {
	if tr.Sender() != nil && !tr.Kind().Known() {
		return nil, ErrTransportKind
	}
	if c.Offline && tr.Kind() == envelopeport.ViaNetwork {
		return nil, ErrOffline
	}
	local, err := c.Kit.Local(ctx)
	if err != nil {
		return nil, err
	}
	defer local.Destroy()
	now := c.Clock.Now()
	slotNow, err := c.Chain.Slot(ctx, now)
	if err != nil {
		return nil, err
	}
	// The cold-key rule reads the role history of each slot's key, which may read
	// the store: it is decided before the transaction opens (a store read inside
	// an Update of the same handle would wait for itself). It is decided for
	// every transport: over a network it refuses the request, and over a file it
	// sets the outbox item's ColdKey from the same rule, so a request whose file
	// flush failed is never flushed into a network later.
	coldSlots := c.coldSlots(ctx, in.Ref)
	var results []SlotResult
	err = c.Store.Update(ctx, func(w ports.NamedWriter) error {
		results = nil
		l, err := c.loadCollection(w, c.TxIDs, in.Ref)
		if err != nil {
			return err
		}
		if st := l.coll.StateAtTip(slotNow); st != signing.OpenIncomplete {
			return notOpen(l.coll, st)
		}
		body, view, aux, err := c.bodyOf(l.coll)
		if err != nil {
			return err
		}
		need, err := signings.Required(c.Viewer, l.coll.Body.CBOR)
		if err != nil {
			return err
		}
		if err := need.CheckSession(l.coll); err != nil {
			return err
		}
		byFile := c.memberRule(l.coll, view, need)
		ttlTime, err := c.Chain.SlotTime(ctx, l.coll.TTL)
		if err != nil {
			return err
		}
		// INV-009: no later than the time of the TTL slot, no later than 7
		// days after creation.
		expires := now.Add(party.MaxRequestLifetime)
		if ttlTime.Before(expires) {
			expires = ttlTime
		}
		expires = expires.Truncate(time.Second)
		if !expires.After(now) {
			return fmt.Errorf("%w: the ttl slot's time has passed", ErrNotOpen)
		}
		_, ps, err := c.loadParties(w)
		if err != nil {
			return err
		}
		st, err := readCoord(w)
		if err != nil {
			return err
		}
		id := collectionID(in.Ref, l.coll)
		cs := st.Track(hexColl(id), in.Ref)
		cs.Body = hexHash([32]byte(l.coll.Body.ID))
		var items []OutItem
		for i, s := range l.coll.Slots {
			r := SlotResult{Slot: i, Name: s.Name, Party: s.PartyFingerprint}
			switch {
			case s.Filled():
				r.Status = SlotFilled
			case s.Role.IsCold() && !s.Assigned():
				// Its holder has a file, not a session (SPO-Xparty-PRE-202).
				r.Status = SlotByFile
			default:
				p, err := assignable(ps, s)
				if err != nil {
					r.Status, r.Err = SlotRefused, err
					break
				}
				if s.Member && byFile != nil {
					r.Status, r.Err = SlotRefused, byFile
					ev := eventOf(now, "request-not-created", hexColl(id), i, l.coll.Body.ID)
					ev.Peer, ev.Reason = p.Fingerprint.String(), byFile.Error()
					if err := appendEvent(w, ev); err != nil {
						return err
					}
					break
				}
				if !tr.Kind().IsFile() && coldSlots[s.Name] {
					r.Status, r.Err = SlotRefused, ErrColdKeyOverNetwork
					ev := eventOf(now, "request-not-created", hexColl(id), i, l.coll.Body.ID)
					ev.Peer, ev.Reason = p.Fingerprint.String(), ErrColdKeyOverNetwork.Error()
					if err := appendEvent(w, ev); err != nil {
						return err
					}
					break
				}
				if !in.Renew && cs.Slots[i].WaitsFor(hexFP(p.Fingerprint), now) {
					r.Status = SlotAlreadyRequested
					break
				}
				req := party.SigningRequest{Collection: id, Slot: party.SlotID(i), KeyRole: s.Role, KeyHash: [28]byte(s.KeyHash),
					Operation: string(custody.OpWitnessTx), TxBody: body, BodyHash: [32]byte(l.coll.Body.ID), TTLSlot: l.coll.TTL,
					NetworkMagic: c.NetworkMagic, Purpose: in.Purpose, AuxData: aux}
				if err := party.CheckRequestExpiry(now, expires, ttlTime); err != nil {
					return err
				}
				env, mid, err := local.Seal(p.Identity, req, now, expires)
				if err != nil {
					r.Status, r.Err = SlotRefused, err
					break
				}
				cs.Ask(i, hexMsg(mid), hexFP(p.Fingerprint), now, expires)
				items = append(items, OutItem{ID: hexMsg(mid), To: hexFP(p.Fingerprint), Type: string(party.TypeSigningRequest),
					Subject: aboutSlot(hexColl(id), i), NeverOverNetwork: coldSlots[s.Name], AnswerSettles: true,
					Expires: expires.Unix(), TTL: l.coll.TTL, Envelope: env})
				ev := eventOf(now, "request-sealed", hexColl(id), i, l.coll.Body.ID)
				ev.Peer, ev.Detail = p.Fingerprint.String(), hexMsg(mid)
				if err := appendEvent(w, ev); err != nil {
					return err
				}
				r.Status = SlotRequested
			}
			results = append(results, r)
		}
		if err := writeJSON(w, coordRef, st); err != nil {
			return err
		}
		return c.enqueue(w, now, local.Identity().Fingerprint(), items...)
	})
	if err != nil {
		return nil, err
	}
	if tr.Sender() != nil {
		if _, err := c.Outbox().Flush(ctx, tr); err != nil {
			return results, err
		}
	}
	return results, nil
}

// ---- receiving ------------------------------------------------------------------

// authorise is step 8 of SPO-Xparty-PRE-002 for the coordinator: only the
// messages a coordinator receives, from a party the role rules allow, with a
// slot signer taken from the store and never from the message.
func (c Coordinator) authorise(r ports.NamedReader, st signing.Asked, ps []party.Party, o partyport.OpenedEnvelope, sender party.Party, t party.Type, b party.Body) error {
	var concern party.Concern
	switch m := b.(type) {
	case party.SigningResponse:
		concern = c.slotConcern(r, st, ps, m.Collection, m.Slot)
		if c.lateSigner(r, st, m.Collection, m.Slot, sender) {
			concern = party.Concern{SlotSigner: sender.Fingerprint, HasSlotSigner: true}
		}
	case party.SigningRefusal:
		concern = c.slotConcern(r, st, ps, m.Collection, m.Slot)
		if c.lateSigner(r, st, m.Collection, m.Slot, sender) {
			concern = party.Concern{SlotSigner: sender.Fingerprint, HasSlotSigner: true}
		}
	case party.Hello:
		if err := party.CheckHelloExpiry(o.Created(), o.Expires()); err != nil {
			return err
		}
	case party.RotationAnnouncement:
		return c.rotation().Authorise(c.Clock.Now(), sender, m)
	case party.ProofChallenge, party.ProofAnswer, party.Note, party.WalletBinding, party.WalletRevoke,
		party.DeviceRevoke, party.ProofRenewal,
		party.HoldTerms, party.HoldAnswer, party.HoldReceipt:
	default:
		return fmt.Errorf("%w: a coordinator does not receive a %s", party.ErrNotAuthorised, t)
	}
	return party.Authorise(sender, t, concern)
}

// slotConcern finds, in our own state, who signs the slot a response names.
func (c Coordinator) slotConcern(r ports.NamedReader, st signing.Asked, ps []party.Party, cid party.CollectionID, slot party.SlotID) party.Concern {
	cs := st.Find(hexColl(cid))
	if cs == nil {
		return party.Concern{}
	}
	l, err := c.loadCollection(r, c.TxIDs, cs.Ref)
	if err != nil || collectionID(cs.Ref, l.coll) != cid || int(slot) >= len(l.coll.Slots) {
		return party.Concern{}
	}
	fp := l.coll.Slots[slot].PartyFingerprint
	for _, p := range ps {
		if l.coll.Slots[slot].Assigned() && p.Fingerprint == fp {
			return party.Concern{SlotSigner: p.Fingerprint, HasSlotSigner: true}
		}
	}
	return party.Concern{}
}

// lateSigner reports that a response or a refusal for a slot is a late one from
// the party the slot's request was sealed to: the collection is closed (the
// coordinator announced its end, or its record is gone or was replaced by
// another) and the sender is the recorded signer of that slot. Such a message is
// not an impersonation, and the "not the signer of that slot" refusal is
// kept for a live collection and for any other sender (SPO-Xparty-INV-041).
func (c Coordinator) lateSigner(r ports.NamedReader, st signing.Asked, cid party.CollectionID, slot party.SlotID, sender party.Party) bool {
	cs := st.Find(hexColl(cid))
	if cs == nil {
		return false
	}
	who := hexFP(sender.Fingerprint)
	if cs.TookBackFrom(int(slot), who) {
		return true // the request was taken back (SPO-Xparty-INV-203)
	}
	if !cs.AskedOf(int(slot), who) {
		return false
	}
	if cs.Closed != "" {
		return true
	}
	// gone, or replaced by another collection. A record that cannot be read or
	// parsed is not "gone": a live collection must not lose a valid response to a
	// storage fault, so that case stays a refusal.
	l, err := c.loadCollection(r, c.TxIDs, cs.Ref)
	return errors.Is(err, ErrNoCollection) || (err == nil && collectionID(cs.Ref, l.coll) != cid)
}

// Handle takes one envelope that arrived by file or over a network and runs
// the whole of SPO-Xparty-PRE-002 (decrypt, version, sender, signature,
// recipient, window, replay, authorisation), then the message's effect. The
// replay entry, the effect and the audit event commit in one Store.Update
// (SPO-Xparty-INV-007). A refusal is recorded with its reason and returns
// Handled{Refused: true}; nothing is ever sent back for it (INV-006).
//
// The checks do not depend on how the envelope arrived (SPO-Xparty-SEC-002).
// How it arrived is set by the transport that delivered it and only reaches
// the audit record and the offline rule (SPO-Xparty-INV-024).
//
// A response that was accepted and arrives again, which a signer does when it
// answers a re-sent request from its stored response, is acknowledged without
// effect and without a security event (SPO-Xparty-INV-017).
//
// spec: SPO-Xparty-PRE-002, SPO-Xparty-PRE-005, SPO-Xparty-INV-006, SPO-Xparty-INV-007, SPO-Xparty-INV-010, SPO-Xparty-INV-014, SPO-Xparty-INV-015, SPO-Xparty-INV-017, SPO-Xparty-INV-021, SPO-Xparty-INV-024, SPO-Xparty-SEC-002, SPO-Xparty-OUT-004, SPO-Xparty-OUT-005
func (c Coordinator) Handle(ctx context.Context, rcv envelopeport.Received) (Handled, error) {
	raw, via := rcv.Envelope, rcv.Via()
	if c.Offline && !via.IsFile() {
		return Handled{}, ErrOffline
	}
	local, err := c.Kit.Local(ctx)
	if err != nil {
		return Handled{}, err
	}
	defer local.Destroy()
	now := c.Clock.Now()
	slotNow, err := c.Chain.Slot(ctx, now)
	if err != nil {
		return Handled{}, err
	}
	var o partyport.OpenedEnvelope
	var body party.Body
	var answered, dup, late bool // dup: the id is that of an accepted answer; answered: it is that slot's; late: see lateSigner
	err = c.Store.View(ctx, func(r ports.NamedReader) error {
		lookup, ps, err := c.loadParties(r)
		if err != nil {
			return err
		}
		if o, err = local.Open(raw, lookup, now); err != nil {
			return err
		}
		st, err := readCoord(r)
		if err != nil {
			return err
		}
		body, err = o.Admit(func(id party.MessageID) (bool, error) {
			if st.IsAnswer(hexMsg(id)) {
				dup = true
				return false, nil // INV-017: acknowledged below, if it names its own slot
			}
			return c.Replay.Seen(r, id, now)
		},
			func(sender party.Party, t party.Type, b party.Body) error {
				return c.authorise(r, st, ps, o, sender, t, b)
			})
		if err != nil {
			return err
		}
		switch m := body.(type) {
		case party.SigningResponse:
			late = c.lateSigner(r, st, m.Collection, m.Slot, o.Sender())
		case party.SigningRefusal:
			late = c.lateSigner(r, st, m.Collection, m.Slot, o.Sender())
		}
		return nil
	})
	if err != nil {
		if local.IsRefusal(err) {
			return c.refusalEvent(ctx, local, err, via)
		}
		return Handled{}, err
	}
	h := Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true}
	if dup {
		err = c.Store.View(ctx, func(r ports.NamedReader) error {
			st, err := readCoord(r)
			if err != nil {
				return err
			}
			switch m := body.(type) {
			case party.SigningResponse:
				answered = st.AnsweredBy(hexColl(m.Collection), int(m.Slot), hexMsg(o.ID()))
			case party.SigningRefusal:
				answered = st.AnsweredBy(hexColl(m.Collection), int(m.Slot), hexMsg(o.ID()))
			}
			return nil
		})
		if err != nil {
			return Handled{}, err
		}
		if answered {
			h.Effect, h.Reason = "acknowledged", "duplicate of an accepted answer"
			return h, nil
		}
		return c.refuse(ctx, o, partyport.ErrReplay, now)
	}
	if late {
		return c.onLate(ctx, o, body, now)
	}
	if isCommon(body) {
		return c.handleCommon(ctx, o, body, via, now)
	}
	err = c.Store.Update(ctx, func(w ports.NamedWriter) error {
		var err error
		switch m := body.(type) {
		case party.SigningResponse:
			h, err = c.onResponse(w, o, m, slotNow, now)
		case party.SigningRefusal:
			h, err = c.onRefusal(w, o, m, now)
		case party.Hello:
			h, err = c.onHello(w, o, now)
		}
		return err
	})
	var rf *appmail.Refusal
	if errors.As(err, &rf) {
		// The refusal was found while applying the effect: nothing of the
		// effect was kept; the reason is recorded on its own.
		return c.refuse(ctx, o, rf.Err, now)
	}
	if err != nil {
		return Handled{}, err
	}
	if h.Complete && c.Complete != nil {
		if err := c.finish(ctx, body.(party.SigningResponse).Collection); err != nil {
			return h, err
		}
	}
	return h, nil
}

// onLate takes a response or a refusal that reached a closed collection from the
// party its request was sealed to, and whose id was not accepted before. It has
// no effect on the collection. Its id is recorded in the replay log, so that
// any later delivery of the same envelope is an ordinary replay (refused as one,
// by the replay check, and not as an impersonation), and one event of its own
// kind records it: not a refusal, and not coalesced into one
// (SPO-Xparty-INV-041).
func (c Coordinator) onLate(ctx context.Context, o partyport.OpenedEnvelope, body party.Body, now time.Time) (Handled, error) {
	var cid party.CollectionID
	var slot party.SlotID
	switch m := body.(type) {
	case party.SigningResponse:
		cid, slot = m.Collection, m.Slot
	case party.SigningRefusal:
		cid, slot = m.Collection, m.Slot
	}
	h := Handled{Type: o.Type(), Sender: o.Sender().Fingerprint, HasSender: true, Effect: "late-response", Reason: "the collection was already closed, or the request was withdrawn"}
	err := c.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := c.accept(w, o, now, "it came after the collection was closed or the request withdrawn: it has no effect"); err != nil {
			return err
		}
		ev := eventOf(now, "late-response", hexColl(cid), int(slot), [32]byte{})
		ev.Peer, ev.Reason, ev.Detail = o.Sender().Fingerprint.String(), h.Reason, string(o.Type())
		return appendEvent(w, ev)
	})
	var rf *appmail.Refusal
	if errors.As(err, &rf) {
		return c.refuse(ctx, o, rf.Err, now)
	}
	return h, err
}

func (c Coordinator) onHello(w ports.NamedWriter, o partyport.OpenedEnvelope, now time.Time) (Handled, error) {
	// A Hello authenticates the connection, and it is how the coordinator
	// learns that a signer is connected: every request of that signer that
	// has no answer yet is sent again, with the same message id, until its slot
	// is filled or it expires (SPO-Xparty-INV-017, INV-021). The Hello's id is
	// kept until its expiry, at most five minutes.
	if err := c.Replay.Record(w, o.Sender().Fingerprint, o.ID(), o.Expires(), now); err != nil {
		return Handled{}, appmail.Refused(err)
	}
	from := o.Sender().Fingerprint
	if err := c.settle(w, func(b *mail.Outbox) { b.RearmUnanswered(&from) }); err != nil {
		return Handled{}, err
	}
	ev := eventOf(now, "hello", "", 0, [32]byte{})
	ev.Peer = o.Sender().Fingerprint.String()
	return Handled{Type: party.TypeHello, Sender: o.Sender().Fingerprint, HasSender: true, Effect: "hello"}, appendEvent(w, ev)
}

func (c Coordinator) onRefusal(w ports.NamedWriter, o partyport.OpenedEnvelope, m party.SigningRefusal, now time.Time) (Handled, error) {
	st, err := readCoord(w)
	if err != nil {
		return Handled{}, err
	}
	cs := st.Find(hexColl(m.Collection))
	if cs == nil {
		return Handled{}, appmail.Refused(ErrNoCollection)
	}
	ss := cs.Slots[int(m.Slot)]
	if ss.LastRequest != hexMsg(m.Request) {
		return Handled{}, appmail.Refused(party.ErrStaleRequest)
	}
	if m.Reason == party.NoticeNotChecked {
		return c.onNotChecked(w, o, m, st, cs, now)
	}
	cs.Refused(int(m.Slot), hexMsg(o.ID()), m.Reason.String())
	if err := writeJSON(w, coordRef, st); err != nil {
		return Handled{}, err
	}
	if err := c.settle(w, func(b *mail.Outbox) { b.Answered(ss.LastRequest, m.Reason.String(), now) }); err != nil { // the answer arrived: stop re-sending the request
		return Handled{}, err
	}
	if err := c.accept(w, o, now, "refused: "+m.Reason.String()); err != nil {
		return Handled{}, err
	}
	ev := eventOf(now, "request-refused-by-signer", hexColl(m.Collection), int(m.Slot), [32]byte{})
	ev.Peer, ev.Reason = o.Sender().Fingerprint.String(), m.Reason.String()
	return Handled{Type: party.TypeSigningRefusal, Sender: o.Sender().Fingerprint, HasSender: true, Effect: "refusal-recorded", Reason: m.Reason.String(), FilledKind: cs.Ref.Kind, Filled: cs.Ref.Name},
		appendEvent(w, ev)
}

// onNotChecked records that the signer's device has the request and could not look
// at the chain to check it. It is not an answer: the slot goes on waiting for one,
// and the request that was sent stays the one it must name.
//
// spec: SPO-Xparty-INV-201
func (c Coordinator) onNotChecked(w ports.NamedWriter, o partyport.OpenedEnvelope, m party.SigningRefusal, st signing.Asked, cs *signing.AskedSession, now time.Time) (Handled, error) {
	if cs.NotChecked(int(m.Slot), now) {
		if err := writeJSON(w, coordRef, st); err != nil {
			return Handled{}, err
		}
		if err := c.settle(w, func(b *mail.Outbox) { b.Unchecked(hexMsg(m.Request), now) }); err != nil {
			return Handled{}, err
		}
	}
	if err := c.accept(w, o, now, "not a refusal: "+m.Reason.String()+". It is kept there and checked again"); err != nil {
		return Handled{}, err
	}
	ev := eventOf(now, "request-not-checked-by-signer", hexColl(m.Collection), int(m.Slot), [32]byte{})
	ev.Peer, ev.Reason = o.Sender().Fingerprint.String(), m.Reason.String()
	return Handled{Type: party.TypeSigningRefusal, Sender: o.Sender().Fingerprint, HasSender: true, Effect: "not-checked", Reason: m.Reason.String()},
		appendEvent(w, ev)
}

// onResponse is SPO-Xparty-PRE-005 and INV-014, in one transaction with the
// replay entry.
func (c Coordinator) onResponse(w ports.NamedWriter, o partyport.OpenedEnvelope, m party.SigningResponse, slotNow uint64, now time.Time) (Handled, error) {
	h := Handled{Type: party.TypeSigningResponse, Sender: o.Sender().Fingerprint, HasSender: true}
	st, err := readCoord(w)
	if err != nil {
		return h, err
	}
	cs := st.Find(hexColl(m.Collection))
	if cs == nil {
		return h, appmail.Refused(ErrNoCollection)
	}
	l, err := c.loadCollection(w, c.TxIDs, cs.Ref)
	if err != nil {
		return h, appmail.Refused(err)
	}
	if collectionID(cs.Ref, l.coll) != m.Collection {
		return h, appmail.Refused(fmt.Errorf("%w: it was replaced by another", ErrNoCollection))
	}
	if int(m.Slot) >= len(l.coll.Slots) {
		return h, appmail.Refused(party.ErrWrongSlot)
	}
	slot := l.coll.Slots[m.Slot]
	_, ps, err := c.loadParties(w)
	if err != nil {
		return h, err
	}
	var assigned party.Fingerprint
	for _, p := range ps {
		if slot.Assigned() && p.Fingerprint == slot.PartyFingerprint {
			assigned = p.Fingerprint
		}
	}
	vkey, sig, err := party.DecodeWitness(m.Witness)
	if err != nil {
		return h, appmail.Refused(err)
	}
	ss := cs.Slots[int(m.Slot)]
	if ss.LastRequest == "" {
		return h, appmail.Refused(party.ErrStaleRequest) // no request was sent for the slot
	}
	last, err := msgOfHex(ss.LastRequest)
	if err != nil {
		return h, err
	}
	// The collection must be OpenIncomplete. A response for a slot that is
	// already filled is acknowledged without effect even when that fill
	// completed the collection (INV-014): the duplicate of the response that
	// completed it is not a refusal.
	state := l.coll.StateAtTip(slotNow)
	// So is the good answer of a member who was asked and is not needed any more.
	open := state == signing.OpenIncomplete || (state == signing.OpenComplete && (slot.Filled() || l.coll.Enough()))
	err = party.AcceptResponse(party.SlotState{Collection: m.Collection, Slot: m.Slot,
		CollectionOpen: open, Filled: slot.Filled(), AssignedSigner: assigned,
		LastRequest: last, BodyHash: [32]byte(l.coll.Body.ID), KeyHash: [28]byte(slot.KeyHash)}, o.Sender().Fingerprint, m, vkey, sig)
	ev := eventOf(now, "response-accepted", hexColl(m.Collection), int(m.Slot), [32]byte(l.coll.Body.ID))
	ev.Peer = o.Sender().Fingerprint.String()
	switch {
	case errors.Is(err, party.ErrSlotFilled):
		// INV-014: of two valid responses one is stored; the other is
		// acknowledged without effect.
		if err := c.accept(w, o, now, "the slot was filled already: it has no effect"); err != nil {
			return h, err
		}
		ev.Kind, ev.Detail = "response-acknowledged", "slot already filled: no effect"
		h.Effect = "acknowledged"
		return h, appendEvent(w, ev)
	case err != nil:
		return h, appmail.Refused(err)
	case l.coll.Enough():
		if err := c.accept(w, o, now, "the shared wallet has its signatures already: it has no effect"); err != nil {
			return h, err
		}
		cs.Accept(int(m.Slot), hexMsg(o.ID()))
		if err := writeJSON(w, coordRef, st); err != nil {
			return h, err
		}
		if err := c.settle(w, func(b *mail.Outbox) { b.Answered(ss.LastRequest, "", now) }); err != nil {
			return h, err
		}
		ev.Kind, ev.Detail = "response-acknowledged", "the script has its signatures already: no effect"
		h.Effect, h.Reason = "acknowledged", signing.ErrEnough.Error()
		return h, appendEvent(w, ev)
	}
	if err := c.accept(w, o, now, "the signature is in place"); err != nil {
		return h, err
	}
	// Fill verifies the witness once more over the stored body and the
	// slot's key hash, and is the compare-and-set on the collection version.
	// A witness that arrives in an envelope is authenticated: not marked
	// Unauthenticated, as an imported 05c file is (IF-007).
	next, err := l.coll.Fill(signing.Fill{Slot: slot.Name, Witness: txbuild.Witness{VKey: vkey, Signature: sig}, ExpectVersion: l.coll.Version}, slotNow)
	if err != nil {
		return h, appmail.Refused(err)
	}
	l.coll = next
	if err := c.saveCollection(w, l); err != nil {
		return h, err
	}
	cs.Accept(int(m.Slot), hexMsg(o.ID()))
	if err := writeJSON(w, coordRef, st); err != nil {
		return h, err
	}
	if err := c.settle(w, func(b *mail.Outbox) { b.Answered(ss.LastRequest, "", now) }); err != nil { // the answer arrived: stop re-sending the request
		return h, err
	}
	h.Effect = "filled"
	h.FilledKind, h.Filled = string(cs.Ref.Kind), cs.Ref.Name
	h.Complete = next.StateAtTip(slotNow) == signing.OpenComplete
	if err := appendEvent(w, ev); err != nil {
		return h, err
	}
	if h.Complete {
		if cs.Ref.Kind == KindPool {
			h.Pool, h.Payer = cs.Ref.Name, next.PayName
		} else {
			h.Collection = cs.Ref.Name
		}
		if err := appendEvent(w, eventOf(now, "collection-complete", hexColl(m.Collection), 0, [32]byte(next.Body.ID))); err != nil {
			return h, err
		}
	}
	return h, nil
}

// finish runs the Complete callback for a collection that has just become
// complete and announces the outcome to the signers when it was submitted.
func (c Coordinator) finish(ctx context.Context, cid party.CollectionID) error {
	var ref CollectionRef
	err := c.Store.View(ctx, func(r ports.NamedReader) error {
		st, err := readCoord(r)
		if err != nil {
			return err
		}
		cs := st.Find(hexColl(cid))
		if cs == nil {
			return ErrNoCollection
		}
		ref = cs.Ref
		return nil
	})
	if err != nil {
		return err
	}
	return c.CompleteNow(ctx, ref)
}

// CompleteNow runs the Complete callback for a collection and, when the
// transaction was submitted, announces it (CollectionClosed, submitted with
// its transaction id) to every party that was asked for a signature.
//
// spec: SPO-Xparty-OUT-005, SPO-Xparty-OUT-004
func (c Coordinator) CompleteNow(ctx context.Context, ref CollectionRef) error {
	if c.Complete == nil {
		return errors.New("no completion is wired")
	}
	res, err := c.Complete(ctx, ref)
	if err != nil {
		return err
	}
	if res.Submitted {
		return c.Close(ctx, ref, party.OutcomeSubmitted, res.TxID)
	}
	return nil
}

// ---- closing --------------------------------------------------------------------

// Close announces the end of a collection to every party that was asked for
// a signature on it, as an envelope in the outbox (SPO-Xparty-INV-015,
// OUT-004). A collection is closed once.
//
// spec: SPO-Xparty-INV-015, SPO-Xparty-OUT-004
func (c Coordinator) Close(ctx context.Context, ref CollectionRef, outcome party.Outcome, txid chain.TxID) error {
	local, err := c.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	now := c.Clock.Now()
	body := party.CollectionClosed{Outcome: outcome}
	if outcome == party.OutcomeSubmitted || outcome == party.OutcomeQueued {
		body.TxID = txid[:]
	}
	return c.Store.Update(ctx, func(w ports.NamedWriter) error {
		st, err := readCoord(w)
		if err != nil {
			return err
		}
		_, ps, err := c.loadParties(w)
		if err != nil {
			return err
		}
		var items []OutItem
		for cs := range st.Open() {
			if cs.Ref != ref {
				continue
			}
			cid, err := hexCollOf(cs.ID)
			if err != nil {
				return err
			}
			body.Collection = cid
			for _, to := range cs.Recipients() {
				for _, p := range ps {
					if hexFP(p.Fingerprint) != to || !p.Active() {
						continue
					}
					env, mid, err := local.Seal(p.Identity, body, now, now.Add(24*time.Hour))
					if err != nil {
						return err
					}
					items = append(items, OutItem{ID: hexMsg(mid), To: to, Type: string(party.TypeCollectionClosed),
						Subject: aboutSlot(cs.ID, 0), Expires: now.Add(24 * time.Hour).Unix(), Envelope: env})
				}
			}
			cs.Close(string(outcome))
			// A closed collection asks for nothing more: its requests are not
			// sent again when the signer connects.
			if err := c.closeInOutbox(w, cs.ID, now); err != nil {
				return err
			}
			ev := eventOf(now, "collection-"+string(outcome), cs.ID, 0, [32]byte{})
			if outcome == party.OutcomeSubmitted || outcome == party.OutcomeQueued {
				ev.Detail = txid.String()
			}
			if err := appendEvent(w, ev); err != nil {
				return err
			}
		}
		if err := writeJSON(w, coordRef, st); err != nil {
			return err
		}
		return c.enqueue(w, now, local.Identity().Fingerprint(), items...)
	})
}

// Sweep closes the collections that ended without the coordinator saying so:
// one whose TTL slot has passed is Expired (derived from the tip, or the
// clock), one that is gone from its place was discarded (SPO-Xparty-INV-015).
func (c Coordinator) Sweep(ctx context.Context) ([]CollectionRef, error) {
	now := c.Clock.Now()
	// Without a chain time (no tip, no genesis) a collection that was cleared or
	// submitted is still announced; only an expiry cannot be told.
	slotNow, err := c.Chain.Slot(ctx, now)
	haveSlot := err == nil
	if err != nil && !errors.Is(err, ErrNoChainTime) {
		return nil, err
	}
	type decision struct {
		ref     CollectionRef
		outcome party.Outcome
		txid    chain.TxID
	}
	var ds []decision
	err = c.Store.View(ctx, func(r ports.NamedReader) error {
		st, err := readCoord(r)
		if err != nil {
			return err
		}
		for cs := range st.Open() {
			cid, err := hexCollOf(cs.ID)
			if err != nil {
				return err
			}
			l, err := c.loadCollection(r, c.TxIDs, cs.Ref)
			switch {
			case errors.Is(err, ErrNoCollection), err == nil && collectionID(cs.Ref, l.coll) != cid:
				d := decision{ref: cs.Ref, outcome: party.OutcomeDiscarded}
				if id, queued, ok := c.submittedAfterRequest(r, cs); ok {
					d.outcome, d.txid = party.OutcomeSubmitted, id
					if queued {
						d.outcome = party.OutcomeQueued
					}
				}
				ds = append(ds, d)
			case err != nil:
				return err
			case haveSlot && l.coll.StateAtTip(slotNow) == signing.Expired:
				ds = append(ds, decision{ref: cs.Ref, outcome: party.OutcomeExpired})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var out []CollectionRef
	for _, d := range ds {
		if err := c.Close(ctx, d.ref, d.outcome, d.txid); err != nil {
			return out, err
		}
		out = append(out, d.ref)
	}
	return out, nil
}

// submittedAfterRequest tells, for a collection that is gone from its place,
// whether it went because the registration was submitted (the pool's descriptor
// records a submission at or after the collection was first requested, which
// `spo pool register` writes in the transaction that clears the collection)
// and not because it was discarded. It returns the transaction id the first
// request carried. A collection whose body was not recorded, a submission whose
// recorded transaction id is not that body's, and a record that cannot be read,
// are a discard (SPO-Xparty-INV-035).
func (c Coordinator) submittedAfterRequest(r ports.NamedReader, cs *signing.AskedSession) (id chain.TxID, queued, ok bool) {
	if cs.Ref.Kind != KindPool || cs.Body == "" {
		return id, false, false
	}
	b, err := hex.DecodeString(cs.Body)
	if err != nil || len(b) != len(id) {
		return id, false, false
	}
	// A registration that was submitted and waits for its confirmation has no
	// regSubmitted yet (hazard H9): its pending record, under this body's
	// transaction id and naming this pool, is the proof that it was sent.
	if raw, perr := r.Get(ports.NamedRef{Name: cs.Body, Kind: ports.PendingUpdate}); perr == nil {
		if p, perr := assets.ParsePending(raw); perr == nil && p.Kind == assets.PendingPoolRegistration && p.Pool == cs.Ref.Name && p.TxID == cs.Body {
			copy(id[:], b)
			return id, p.Queued, true
		}
	}
	first := cs.FirstAsked()
	sref, err := c.collectionRef(cs.Ref)
	if err != nil || first == 0 {
		return id, false, false
	}
	raw, err := r.Get(sref)
	if err != nil {
		return id, false, false
	}
	d, err := pool.ParseDescriptor(raw)
	if err != nil {
		return id, false, false
	}
	text := d.Text(pool.FieldRegSubmitted)
	stamp, _, _ := strings.Cut(text, " (")
	when, err := time.Parse(time.RFC1123Z, stamp)
	if err != nil || when.Unix() < first {
		return id, false, false
	}
	// The submission must be of THIS collection's transaction: the pool command
	// records the id of what it submitted, and a collection that was replaced by
	// another one (a different body) and then discarded is not announced as
	// submitted because the pool was registered with the other body.
	rec, err := r.Get(ports.NamedRef{Name: cs.Ref.Name, Kind: ports.MultisigSubmitted})
	if err != nil || strings.TrimSpace(string(rec)) != cs.Body {
		return id, false, false
	}
	copy(id[:], b)
	// A registration only queued offline carries no proof that it was sent.
	return id, strings.Contains(text, "(only offline, no proof)"), true
}

// ---- revocation -----------------------------------------------------------------

// OnRevoke is the hook for parties.Revoke (SPO-Xparty-INV-005): inside the
// revocation's transaction, every unfilled slot assigned to the revoked party
// becomes unassigned, and the envelopes not yet delivered to it are dropped.
// A slot that is filled keeps its verified witness.
func (c Coordinator) OnRevoke(w ports.NamedWriter, revoked party.Party) error {
	st, err := readCoord(w)
	if err != nil {
		return err
	}
	now := c.Clock.Now()
	for cs := range st.Open() {
		l, err := c.loadCollection(w, c.TxIDs, cs.Ref)
		if errors.Is(err, ErrNoCollection) {
			continue
		}
		if err != nil {
			return err
		}
		changed := false
		for _, s := range l.coll.Slots {
			if !s.Assigned() || s.PartyFingerprint != revoked.Fingerprint || s.Filled() {
				continue
			}
			if l.coll, err = l.coll.Unassign(s.Name); err != nil {
				return err
			}
			changed = true
			ev := eventOf(now, "slot-unassigned", cs.ID, 0, [32]byte{})
			ev.Peer, ev.Detail = revoked.Fingerprint.String(), s.Name
			if err := appendEvent(w, ev); err != nil {
				return err
			}
		}
		if changed {
			if err := c.saveCollection(w, l); err != nil {
				return err
			}
		}
	}
	_, err = c.dropTo(w, revoked.Fingerprint)
	return err
}

// coldSlots names the slots of a collection whose key must never be asked for
// over a network. It fails closed: a history that cannot be read for certain
// counts as cold.
func (c Coordinator) coldSlots(ctx context.Context, ref CollectionRef) map[string]bool {
	var slots []signing.Slot
	_ = c.Store.View(ctx, func(r ports.NamedReader) error {
		if l, err := c.loadCollection(r, c.TxIDs, ref); err == nil {
			slots = l.coll.Slots
		}
		return nil
	})
	out := map[string]bool{}
	for _, s := range slots {
		out[s.Name] = c.coldKey(ctx, s)
	}
	return out
}

// coldKey is the cold-key rule for one slot (signing.Slot.NeverOverNetwork): a cold
// role (pool cold or committee
// cold) named by the slot, or an identity ever recorded in one. An error reading
// the history refuses (fails closed).
func (c Coordinator) coldKey(ctx context.Context, s signing.Slot) bool {
	if s.NeverOverNetwork(false) || c.History == nil {
		return s.NeverOverNetwork(false)
	}
	id, err := identity.NewRef(identity.KindKeyHash, s.KeyHash[:])
	if err != nil {
		return false // not a key hash: there is no history of keys to consult
	}
	h, known, err := c.History(ctx, id)
	return s.NeverOverNetwork(err != nil || (known && h.HasColdRole()))
}

// OnRotate is the hook for Node.AcceptRotation (SPO-Xparty-INV-032): inside the
// rotation's transaction, every unfilled slot assigned to the retired identity
// is assigned to the new one, so an open collection still reaches the same
// co-signer. A slot is routed by fingerprint, and a rotation changes it.
func (c Coordinator) OnRotate(w ports.NamedWriter, retired, next party.Party) error {
	st, err := readCoord(w)
	if err != nil {
		return err
	}
	for cs := range st.Open() {
		l, err := c.loadCollection(w, c.TxIDs, cs.Ref)
		if errors.Is(err, ErrNoCollection) {
			continue
		}
		if err != nil {
			return err
		}
		var moved int
		if l.coll, moved = l.coll.Reassign(retired.Fingerprint, next.Fingerprint); moved > 0 {
			if err := c.saveCollection(w, l); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- invitations --------------------------------------------------------------------

// SendInvite seals the coordinator's tailcat address to one enrolled party
// and queues it. The address is a Secret (SPO-Xparty-SEC-001): it travels
// only inside this envelope, to this party, and is never in an event or a log
// line. The invitation is sent by whatever transport tr is, normally a file.
//
// spec: SPO-Xparty-SEC-001, SPO-Xparty-INV-010, SPO-Xparty-OUT-004
func (c Coordinator) SendInvite(ctx context.Context, partyName string, inv party.Invite, tr Transport) error {
	if tr.Sender() != nil && !tr.Kind().Known() {
		return ErrTransportKind
	}
	if c.Offline && tr.Kind() == envelopeport.ViaNetwork {
		return ErrOffline
	}
	local, err := c.Kit.Local(ctx)
	if err != nil {
		return err
	}
	defer local.Destroy()
	now := c.Clock.Now()
	err = c.Store.Update(ctx, func(w ports.NamedWriter) error {
		p, err := c.Parties.ByName(w, partyName)
		if err != nil {
			return err
		}
		if !p.Active() || !p.HasRole(party.RoleSigner) {
			return fmt.Errorf("%w: %s", ErrNotSigner, partyName)
		}
		exp := now.Add(24 * time.Hour)
		env, mid, err := local.Seal(p.Identity, inv, now, exp)
		if err != nil {
			return err
		}
		ev := eventOf(now, "invite-sealed", "", 0, [32]byte{})
		ev.Peer = p.Fingerprint.String()
		if err := appendEvent(w, ev); err != nil {
			return err
		}
		return c.enqueue(w, now, local.Identity().Fingerprint(), OutItem{ID: hexMsg(mid), To: hexFP(p.Fingerprint), Type: string(party.TypeInvite), Expires: exp.Unix(), Envelope: env})
	})
	if err != nil {
		return err
	}
	if tr.Sender() != nil {
		_, err = c.Outbox().Flush(ctx, tr)
	}
	return err
}

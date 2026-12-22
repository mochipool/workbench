package multisig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A standalone collection holds the signatures of a transaction that is no pool
// registration: a retirement, a vote, a withdrawal, a delegation, a payment out of
// a shared wallet. It is the machinery of the pool's collection (the same slots, the
// same verification, the same requests and files) under a name of its own.

// ErrNotComplete: a signature is missing.
var ErrNotComplete = errors.New("not every slot is signed")

// OpenCollecting opens the collection name for a transaction that a workflow built
// and the operator confirmed (txflow.Pipeline.Collect).
//
// spec: SPO-Xparty-PRE-301
func (c Coordinator) OpenCollecting(ctx context.Context, name string, in txflow.Collecting) (CollectionRef, error) {
	about := signing.Collected{Needed: int(in.Needed), Kind: in.Summary.Kind, Type: in.Queued.Type, FromName: in.Queued.FromName, FromAddr: string(in.Queued.FromAddr),
		ToName: in.Queued.ToName, ToAddr: string(in.Queued.ToAddr), Description: in.Queued.Description, Notes: in.Summary.Unchecked}
	for _, f := range in.Queued.Extra {
		about.Extra = append(about.Extra, [2]string{f.Key, f.Value})
	}
	for _, r := range in.Consumes {
		about.Consumes = append(about.Consumes, [2]string{r.Name, string(r.Kind)})
	}
	var slots []signing.Slot
	for _, s := range in.Slots {
		slots = append(slots, signing.Slot{Name: s.Label, Role: s.Key.Role, KeyHash: s.Hash, PartyFingerprint: s.Party,
			Script: s.Key.Role == custody.RoleStake && len(s.VKey) > 0, Member: in.Needed > 0 && s.Key.Role == custody.RolePayment})
		if len(s.VKey) > 0 {
			about.Keys = append(about.Keys, [2]string{s.Label, string(s.VKey)})
		}
		if s.Key.Role == custody.RolePoolCold {
			about.Pool = trimNode(s.Label)
		}
	}
	return c.Open(ctx, OpenRequest{Name: name, Body: in.Body, TTL: in.TTL, Slots: slots, Local: in.Local, ByFile: true, About: about})
}

func trimNode(slot string) string {
	const suffix = ".node"
	if len(slot) > len(suffix) && slot[len(slot)-len(suffix):] == suffix {
		return slot[:len(slot)-len(suffix)]
	}
	return ""
}

// StandaloneInfo is a standalone collection as it is stored.
type StandaloneInfo struct {
	Coll  signing.Session
	About signing.Collected
}

func (c Coordinator) standalone(r ports.NamedReader, name string) (loaded, signing.Collected, error) {
	l, err := c.loadCollection(r, c.TxIDs, CollectionRef{Kind: KindStandalone, Name: name})
	if err != nil {
		return loaded{}, signing.Collected{}, err
	}
	if l.about == nil {
		return l, signing.Collected{}, nil // of a version that could not send it
	}
	return l, *l.about, nil
}

// Standalone reads the collection name.
func (c Coordinator) Standalone(ctx context.Context, name string) (StandaloneInfo, error) {
	var out StandaloneInfo
	err := c.Store.View(ctx, func(r ports.NamedReader) error {
		l, about, err := c.standalone(r, name)
		out = StandaloneInfo{Coll: l.coll, About: about}
		return err
	})
	return out, err
}

// vkeyRefOf is where the public key of a slot is stored.
func vkeyRefOf(about signing.Collected, s signing.Slot) ports.NamedRef {
	switch s.Role {
	case custody.RolePoolCold:
		return ports.NamedRef{Name: about.Pool, Kind: ports.NodeVKey}
	case custody.RoleStake:
		return ports.NamedRef{Name: trimStaking(s.Name), Kind: ports.StakingVKey}
	}
	return ports.NamedRef{Name: s.Name, Kind: ports.AddrVKey}
}

func trimStaking(slot string) string {
	const suffix = ".staking"
	if len(slot) > len(suffix) && slot[len(slot)-len(suffix):] == suffix {
		return slot[:len(slot)-len(suffix)]
	}
	return slot
}

// ExportFile makes the witness transfer file of an open slot, the same file as a
// pool registration's: `pool witness sign` signs it on the holder's computer.
//
// spec: SPO-Xparty-IF-301
func (c Coordinator) ExportFile(ctx context.Context, name, slot string) (signing.Slot, []byte, error) {
	var out signing.Slot
	var file []byte
	err := c.Store.View(ctx, func(r ports.NamedReader) error {
		l, about, err := c.standalone(r, name)
		if err != nil {
			return err
		}
		s, ok := l.coll.Slot(slot)
		if !ok {
			if s, ok = l.coll.Slot(slot + ".staking"); !ok {
				return fmt.Errorf("%w: %q", signing.ErrUnknownSlot, slot)
			}
		}
		if s.Filled() {
			return fmt.Errorf("%w: %s", signing.ErrSlotFilled, s.Name)
		}
		var vk []byte
		if i := slices.IndexFunc(about.Keys, func(k [2]string) bool { return k[0] == s.Name }); i >= 0 {
			vk = []byte(about.Keys[i][1])
		} else {
			ref := vkeyRefOf(about, s)
			if vk, err = r.Get(ref); err != nil {
				return fmt.Errorf("%s: %w", ref, err)
			}
		}
		// poolFile is what tells a cold key's file from another; without a pool it
		// is the collection's name.
		poolFile := about.Pool
		if poolFile == "" {
			poolFile = name
		}
		made := time.Unix(int64(l.coll.ID), 0).In(c.Clock.Now().Location()).Format(time.RFC1123Z)
		tf, err := pool.NewTransferFile(l.coll, s.Name, poolFile, name, made, vk)
		if err != nil {
			return err
		}
		out, file = s, tf.Render()
		return nil
	})
	return out, file, err
}

// ImportFile is ImportWitness for a caller that does not ask whether anything changed.
func (c Coordinator) ImportFile(ctx context.Context, name string, file []byte, overwrite bool) (string, signing.Session, error) {
	out, err := c.ImportWitness(ctx, name, file, overwrite)
	return out.Slot, out.Coll, err
}

// Imported is a witness file that was taken in.
type Imported struct {
	Slot string
	Coll signing.Session
	// Unchanged: the slot held this very witness already.
	Unchanged bool
}

// ImportWitness takes a signed witness file into its slot. The witness is verified
// over the stored body and the slot's key, as every other is. The same file again
// changes nothing.
//
// spec: SPO-Xparty-IF-301, SPO-Xparty-INV-844
func (c Coordinator) ImportWitness(ctx context.Context, name string, file []byte, overwrite bool) (Imported, error) {
	tf, err := pool.ParseTransferFile(file)
	if err != nil {
		return Imported{}, err
	}
	now := c.Clock.Now()
	slotNow, err := c.Chain.Slot(ctx, now)
	if err != nil {
		return Imported{}, err
	}
	out := Imported{Slot: tf.SigningName}
	err = c.Store.Update(ctx, func(w ports.NamedWriter) error {
		l, _, err := c.standalone(w, name)
		if err != nil {
			return err
		}
		if !tf.Signed() {
			return ErrFileNotSigned
		}
		if err := tf.Matches(l.coll); err != nil {
			return err
		}
		wit, err := pool.ParseWitnessEnvelope(tf.SignedWitness)
		if err != nil {
			return err
		}
		var changed bool
		if l.coll, changed, err = l.coll.Import(signing.Fill{Slot: tf.SigningName, Witness: wit, ExpectVersion: l.coll.Version, Overwrite: overwrite}, slotNow); err != nil {
			return err
		}
		out.Coll, out.Unchanged = l.coll, !changed
		if !changed {
			return nil
		}
		return c.saveCollection(w, l)
	})
	return out, err
}

// ErrFileNotSigned: the witness file carries no witness.
var ErrFileNotSigned = errors.New("the witness file has not been signed yet")

// Discard gives a collection up: the signatures are lost, the record that waited for
// the transaction goes with them, and the parties that were asked are told.
//
// spec: SPO-Xparty-INV-301
func (c Coordinator) Discard(ctx context.Context, name string) error {
	info, err := c.Standalone(ctx, name)
	if err != nil {
		return err
	}
	if err := c.Store.Update(ctx, func(w ports.NamedWriter) error {
		if _, _, err := c.standalone(w, name); err != nil {
			return err
		}
		if err := deleteIf(w, ports.NamedRef{Name: info.Coll.Body.ID.String(), Kind: ports.PendingUpdate}); err != nil {
			return err
		}
		return w.Delete(ports.NamedRef{Name: name, Kind: ports.MultisigCollection})
	}); err != nil {
		return err
	}
	return c.closeStandalone(ctx, name, party.OutcomeDiscarded, chain.TxID{})
}

func deleteIf(w ports.NamedWriter, ref ports.NamedRef) error {
	if ok, err := w.Exists(ref); err != nil || !ok {
		return err
	}
	return w.Delete(ref)
}

// Ask is what the operator answers for before a complete collection is sent.
type Ask func(ctx context.Context, info StandaloneInfo, view txview.TxView, aux *txview.AuxView) (bool, error)

// SendRequest sends a complete collection.
type SendRequest struct {
	Name     string
	Pipeline txflow.Pipeline
	Params   chain.ProtocolParameters
	Confirm  Ask
}

// Sent is what became of it.
type Sent struct {
	txflow.Result
	About signing.Collected
	// Pending is the record that waits for the transaction, nil when there is none.
	Pending *assets.Pending
}

// Send assembles the stored body with the collected signatures, asks, and submits or
// queues it. Nothing is built again: what goes out is what every holder signed. After
// a submission whose outcome is not known the collection stays, so that the same
// transaction can be sent again. The parties that were asked are told the outcome.
//
// spec: SPO-Xparty-OUT-301
func (c Coordinator) Send(ctx context.Context, req SendRequest) (Sent, error) {
	info, err := c.Standalone(ctx, req.Name)
	if err != nil {
		return Sent{}, err
	}
	coll, about := info.Coll, info.About
	now := c.Clock.Now()
	slotNow, err := c.Chain.Slot(ctx, now)
	if err != nil {
		return Sent{}, err
	}
	switch st := coll.StateAtTip(slotNow); st {
	case signing.OpenComplete:
	case signing.OpenIncomplete:
		if coll.Needed > 0 {
			return Sent{}, fmt.Errorf("%w: %d more of %v", ErrNotComplete, coll.StillNeeded(), coll.Missing())
		}
		return Sent{}, fmt.Errorf("%w: %v", ErrNotComplete, coll.Missing())
	default:
		return Sent{}, fmt.Errorf("%w: it is %s", signing.ErrNotOpen, st)
	}
	_, view, auxRaw, err := c.bodyOf(coll)
	if err != nil {
		return Sent{}, err
	}
	var aux *txview.AuxView
	if len(auxRaw) > 0 {
		a, err := c.Viewer.ViewAux(auxRaw)
		if err != nil {
			return Sent{}, err
		}
		aux = &a
	}
	// The store may have been written since: Witnesses verifies every one again.
	ws, err := coll.Witnesses()
	if err != nil {
		return Sent{}, err
	}
	if req.Confirm == nil {
		return Sent{}, txflow.ErrNoConfirmer
	}
	if ok, err := req.Confirm(ctx, info, view, aux); err != nil {
		return Sent{}, err
	} else if !ok {
		return Sent{}, txflow.ErrDeclined
	}
	out := Sent{About: about}
	pref := ports.NamedRef{Name: coll.Body.ID.String(), Kind: ports.PendingUpdate}
	stage := func(ctx context.Context, _ chain.TxID, _ uint64, queued bool) ([]ports.QueuedField, error) {
		var carried []ports.QueuedField
		err := c.Store.Update(ctx, func(w ports.NamedWriter) error {
			carried = nil
			raw, err := w.Get(pref)
			if errors.Is(err, ports.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			p, err := assets.ParsePending(raw)
			if err != nil {
				return err
			}
			// It was written when the collection was opened: this is when, and how, it
			// goes out.
			p.Queued = queued
			if p.Kind == assets.PendingPoolRetirement {
				p.Stamp = now.Format(time.RFC1123Z)
				if queued {
					p.Stamp += " (only offline, no proof)"
				}
			}
			b, err := p.Marshal()
			if err != nil {
				return err
			}
			if queued {
				var compact bytes.Buffer
				if err := json.Compact(&compact, b); err != nil {
					return err
				}
				carried = []ports.QueuedField{{Key: transfer.KeyAssetPending, Value: compact.String()}}
			}
			out.Pending = &p
			return w.Put(pref, b)
		})
		return carried, err
	}
	q := ports.QueuedTx{Type: about.Type, FromName: about.FromName, FromAddr: chain.Address(about.FromAddr), ToName: about.ToName,
		ToAddr: chain.Address(about.ToAddr), Description: about.Description}
	for _, f := range about.Extra {
		if f[0] == transfer.KeyAssetPending {
			continue // written anew by stage
		}
		q.Extra = append(q.Extra, ports.QueuedField{Key: f[0], Value: f[1]})
	}
	pl := req.Pipeline
	pl.Collect = nil
	if out.Result, err = pl.Deliver(ctx, txflow.Input{Params: req.Params, TTL: coll.TTL, Queued: q, Stage: stage}, coll.Body, nil, ws, false); err != nil {
		return out, err
	}
	outcome := party.OutcomeSubmitted
	if out.Queued {
		outcome = party.OutcomeQueued
	}
	// The announcement comes first: a collection that is gone and not closed would be
	// announced as discarded by the next sweep.
	if err := c.closeStandalone(ctx, req.Name, outcome, out.TxID); err != nil {
		return out, fmt.Errorf("the transaction was sent (%s), but the parties could not be told: %w", out.TxID, err)
	}
	if err := c.Store.Update(ctx, func(w ports.NamedWriter) error {
		for _, r := range about.Consumes {
			if err := deleteIf(w, ports.NamedRef{Name: r[0], Kind: ports.Kind(r[1])}); err != nil {
				return err
			}
		}
		return w.Delete(ports.NamedRef{Name: req.Name, Kind: ports.MultisigCollection})
	}); err != nil {
		return out, fmt.Errorf("the transaction was sent (%s), but its collection could not be cleared: %w", out.TxID, err)
	}
	return out, nil
}

// Standalones names the standalone collections that are stored, in the order they
// were opened.
func (c Coordinator) Standalones(ctx context.Context) ([]string, error) {
	var out []string
	err := c.Store.View(ctx, func(r ports.NamedReader) error {
		out = nil
		st, err := readCoord(r)
		if err != nil {
			return err
		}
		for _, cs := range st.Collections {
			if cs.Ref.Kind != KindStandalone || cs.Closed != "" {
				continue
			}
			if ok, err := r.Exists(ports.NamedRef{Name: cs.Ref.Name, Kind: ports.MultisigCollection}); err != nil {
				return err
			} else if ok {
				out = append(out, cs.Ref.Name)
			}
		}
		return nil
	})
	return out, err
}

// closeStandalone is Close for a workspace that may have no party identity: it asked
// nobody, so there is nobody to tell and only the record is closed.
func (c Coordinator) closeStandalone(ctx context.Context, name string, outcome party.Outcome, txid chain.TxID) error {
	ref := CollectionRef{Kind: KindStandalone, Name: name}
	identity := false
	if err := c.Store.View(ctx, func(r ports.NamedReader) (err error) {
		identity, err = r.Exists(ports.NamedRef{Name: "local", Kind: ports.PartyIdentity})
		return err
	}); err != nil {
		return err
	}
	if identity {
		return c.Close(ctx, ref, outcome, txid)
	}
	return c.Store.Update(ctx, func(w ports.NamedWriter) error {
		st, err := readCoord(w)
		if err != nil {
			return err
		}
		for i := range st.Collections {
			cs := &st.Collections[i]
			if cs.Ref != ref || cs.Closed != "" {
				continue
			}
			cs.Closed = string(outcome)
			ev := eventOf(c.Clock.Now(), "collection-"+string(outcome), cs.ID, 0, [32]byte{})
			if txid != (chain.TxID{}) {
				ev.Detail = txid.String()
			}
			if err := appendEvent(w, ev); err != nil {
				return err
			}
		}
		return writeJSON(w, coordRef, st)
	})
}

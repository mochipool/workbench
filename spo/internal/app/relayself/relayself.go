// Package relayself is the lifecycle of this device's own wallet proof (ADR 0014
// decision 3; spec Xrelaybind "The binding this device holds"): the binding a
// payment or stake key signed for this device, made with a software key or
// printed for an external wallet and imported. It is one record in the encrypted
// store (ports.RelayOwn). The device gives the binding to its peers with its
// identity document; no service takes part.
//
// Signing goes through app/relaybinding only, which takes the closed wallet key
// (relaywallet) and checks the role history; this package never names a signer
// port.
package relayself

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/relaybinding"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relaybind"
	"github.com/mochipool/workbench/spo/internal/domain/relaywallet"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var ref = ports.NamedRef{Name: "self", Kind: ports.RelayOwn}

// RenewMargin is how close to its end a binding is shown as due for renewal
// (ADR 0014 decision 3: 14 days).
const RenewMargin = 14 * 24 * time.Hour

// Refusals.
var (
	// ErrOlder: the binding starts before the one held.
	ErrOlder = errors.New("relayself: the binding starts before the one this device holds")
	// ErrNoPrepared: there is no prepared request of that kind to import into.
	ErrNoPrepared = errors.New("relayself: nothing was prepared for an external wallet: run the command with --print first")
	// ErrNoBinding: the device holds no binding.
	ErrNoBinding = errors.New("relayself: this device has no binding")
	// ErrPoolID: the wallet key is the id of a pool this workspace knows. A pool
	// id is the hash of a pool cold key, which never signs a binding.
	ErrPoolID = errors.New("relayself: the wallet key is the id of a pool this workspace knows (a pool id is the hash of its cold key): " +
		"the wallet key is a payment or stake key, never a pool cold key")
	// ErrNoPoolSource: the use case has no source of the workspace's pool ids, so
	// the cold-key rule cannot be checked and nothing is signed.
	ErrNoPoolSource = errors.New("relayself: no source of this workspace's pool ids: a wallet key cannot be checked against them")
)

// Service is the use cases. Store, Clock, Device and Sign are required, and
// PoolIDs for every path that names a wallet key.
type Service struct {
	Store ports.NamedStore
	Clock ports.Clock
	// Device is this device's party fingerprint.
	Device party.Fingerprint
	// Sign makes and verifies the statements (relaybinding.Service with the
	// vault signer, the clock and the role-history source).
	Sign relaybinding.Service
	// PoolIDs is every pool id this workspace knows: its own pools (by their
	// pool id records or cold verification keys) and every pool named in the
	// scope of an enrolled party. A wallet key that is one of them is refused on
	// every path that names a wallet key (ErrPoolID). Nil refuses those paths.
	PoolIDs func(ctx context.Context) (map[[28]byte]bool, error)
}

// Load reads the state.
func (s Service) Load(ctx context.Context) (State, error) {
	var st State
	err := s.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		st, err = load(r, s.Device)
		return err
	})
	return st, err
}

func load(r ports.NamedReader, self party.Fingerprint) (State, error) {
	b, err := r.Get(ref)
	if errors.Is(err, ports.ErrNotFound) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	return Decode(b, self)
}

func save(w ports.NamedWriter, st State) error {
	b, err := Encode(st)
	if err != nil {
		return err
	}
	return w.Put(ref, b)
}

// update runs fn on the state inside one transaction and stores the result. A
// foreign binding read from the record is not written back.
func (s Service) update(ctx context.Context, fn func(st *State) error) error {
	return s.Store.Update(ctx, func(w ports.NamedWriter) error {
		st, err := load(w, s.Device)
		if err != nil {
			return err
		}
		if err := fn(&st); err != nil {
			return err
		}
		return save(w, st)
	})
}

func (s Service) lastNotBefore(st State) int64 {
	if nb, ok := st.NotBefore[s.Device]; ok {
		return nb
	}
	return relaybind.NoTombstone
}

// checkNotPool refuses a wallet key that is a pool id this workspace knows.
func (s Service) checkNotPool(ctx context.Context, k [28]byte) error {
	if s.PoolIDs == nil {
		return ErrNoPoolSource
	}
	ids, err := s.PoolIDs(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoPoolSource, err)
	}
	if ids[k] {
		return fmt.Errorf("%w: %x", ErrPoolID, k[:])
	}
	return nil
}

// keyOfExternal is K of an external wallet: its key hash, or the key-hash
// credential of the address.
func keyOfExternal(w relaybinding.ExternalWallet) ([28]byte, error) {
	if len(w.Address) != 0 {
		k, _, err := relaybind.KeyOfAddress(w.Address)
		return k, err
	}
	return w.KeyHash, nil
}

// CheckExternal checks the key of an external wallet before anything is printed
// for it: it is no pool id this workspace knows, and its role history here, when
// there is one, holds only payment and stake. known reports that this workspace
// has a history of the key; for an unknown key the command asks the operator to
// confirm that it is a payment or stake key.
//
// spec: SPO-Xrelaybind-IF-021
func (s Service) CheckExternal(ctx context.Context, w relaybinding.ExternalWallet) (known bool, err error) {
	k, err := keyOfExternal(w)
	if err != nil {
		return false, err
	}
	if err := s.checkNotPool(ctx, k); err != nil {
		return false, err
	}
	return s.Sign.CheckExternalKey(ctx, k)
}

// setBinding is the client's SetBinding rule (SPO-Xrelaybind-PRE-059): the
// binding verifies for this device on the clock; one that starts before the
// one held is ErrOlder; the same statement again is no change.
func (s Service) setBinding(st *State, statement, key []byte) error {
	pol := s.Sign.Policy
	if pol == (relaybind.Policy{}) {
		pol = relaybind.DefaultPolicy()
	}
	sm, err := relaybind.ParseStatement(statement)
	if err != nil {
		return err
	}
	vkey, err := relaybind.ParseCOSEKey(key)
	if err != nil {
		return err
	}
	vb, err := relaybind.VerifyBinding(sm, vkey, s.Device, s.Clock.Now().Unix(), pol)
	if err != nil {
		return err
	}
	b := vb.Binding()
	if cur := st.Binding; cur != nil {
		if bytes.Equal(cur.Statement, statement) && bytes.Equal(cur.Key, key) {
			return nil
		}
		if b.From < cur.From {
			return fmt.Errorf("%w: it starts at %d, the one held at %d", ErrOlder, b.From, cur.From)
		}
	}
	st.Binding = &Binding{Statement: bytes.Clone(statement), Key: bytes.Clone(key), WalletKey: party.WalletKey(vb.Key()), Device: b.Device, From: b.From, Until: b.Until}
	return nil
}

// SetBinding stores a binding this device got from elsewhere (a renewal signed
// on another path), by the rule of SPO-Xrelaybind-PRE-059.
//
// spec: SPO-Xrelaybind-PRE-059
func (s Service) SetBinding(ctx context.Context, statement, key []byte) error {
	return s.update(ctx, func(st *State) error { return s.setBinding(st, statement, key) })
}

// Bind signs a binding of this device with a key of the vault and stores it.
// The plan is relaybinding's: a *relaybinding.WaitError when a revoke of this
// device, in a record of an earlier version, is too recent; nothing is signed or
// stored then. A key that is a pool
// id this workspace knows is refused before anything is signed.
//
// spec: SPO-Xrelaybind-IF-021, SPO-Xrelaybind-PRE-059, SPO-Xrelaybind-SEC-075
func (s Service) Bind(ctx context.Context, key relaywallet.WalletKey, lifetime time.Duration) (relaybinding.BindingResult, error) {
	if err := s.checkNotPool(ctx, key.KeyHash()); err != nil {
		return relaybinding.BindingResult{}, err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return relaybinding.BindingResult{}, err
	}
	res, err := s.Sign.SignBinding(ctx, key, s.Device, lifetime, s.lastNotBefore(st))
	if err != nil {
		return relaybinding.BindingResult{}, err
	}
	return res, s.update(ctx, func(st *State) error { return s.setBinding(st, res.Statement, res.COSEKey) })
}

// PrintBinding prepares a binding of this device for an external wallet and
// stores the prepared request, replacing any earlier one. A key that is a pool
// id this workspace knows is refused before anything is printed.
//
// spec: SPO-Xrelaybind-IF-021, SPO-Xrelaybind-PRE-059, SPO-Xrelaybind-SEC-075
func (s Service) PrintBinding(ctx context.Context, w relaybinding.ExternalWallet, lifetime time.Duration) (relaybinding.Prepared, error) {
	if _, err := s.CheckExternal(ctx, w); err != nil {
		return relaybinding.Prepared{}, err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return relaybinding.Prepared{}, err
	}
	p, err := s.Sign.PrepareBinding(ctx, w, s.Device, lifetime, s.lastNotBefore(st))
	if err != nil {
		return relaybinding.Prepared{}, err
	}
	return p, s.update(ctx, func(st *State) error { st.Prepared = &p; return nil })
}

func (s Service) prepared(ctx context.Context, kind relaybinding.PreparedKind) (relaybinding.Prepared, error) {
	st, err := s.Load(ctx)
	if err != nil {
		return relaybinding.Prepared{}, err
	}
	if st.Prepared == nil || st.Prepared.Kind != kind {
		return relaybinding.Prepared{}, ErrNoPrepared
	}
	return *st.Prepared, nil
}

// ImportBinding verifies the external wallet's answer against the stored
// request (relaybinding.ImportBinding), stores the binding and clears the
// request.
//
// spec: SPO-Xrelaybind-IF-021, SPO-Xrelaybind-PRE-059, SPO-Xrelaybind-SEC-075
func (s Service) ImportBinding(ctx context.Context, sign1, coseKey []byte) (relaybinding.ImportedBinding, error) {
	p, err := s.prepared(ctx, relaybinding.PreparedBindingKind)
	if err != nil {
		return relaybinding.ImportedBinding{}, err
	}
	got, err := s.Sign.ImportBinding(ctx, p, sign1, coseKey)
	if err != nil {
		return relaybinding.ImportedBinding{}, err
	}
	if err := s.checkNotPool(ctx, got.WalletKey); err != nil {
		return relaybinding.ImportedBinding{}, err
	}
	return got, s.update(ctx, func(st *State) error {
		if err := s.setBinding(st, got.Statement, got.COSEKey); err != nil {
			return err
		}
		st.Prepared = nil
		return nil
	})
}

// OnRotated is the rotation's hook (multisig.RotateIdentity), in its store
// transaction, after the identity check: the record is read as the old device's
// (s.Device must be old), and its binding and any prepared request are dropped,
// because they name the replaced device. The new device starts with no binding.
// dropped reports that there was a binding, and until when it is valid: a peer
// that holds it cannot use it for the new device.
//
// spec: SPO-Xrelaybind-SEC-076
func (s Service) OnRotated(w ports.NamedWriter, old party.Fingerprint) (dropped bool, until int64, err error) {
	if old != s.Device {
		return false, 0, fmt.Errorf("relayself: the rotation is of %s, this service is for %s", old, s.Device)
	}
	if _, err := w.Get(ref); errors.Is(err, ports.ErrNotFound) {
		return false, 0, nil // nothing to drop, and no record is made
	}
	st, err := load(w, old)
	if err != nil {
		return false, 0, err
	}
	if st.Binding != nil {
		dropped, until = true, st.Binding.Until
	}
	st.Binding, st.Prepared = nil, nil
	return dropped, until, save(w, st)
}

// Status is how this device's binding stands.
type Status struct {
	Binding  *Binding
	DaysLeft int
	RenewDue bool // within RenewMargin of its end
	Expired  bool
	Prepared *relaybinding.Prepared
	// Foreign is a stored binding of another device (from before a rotation);
	// ForeignPrepared a prepared binding request for another device. Both are
	// dropped at the next write.
	Foreign         *Binding
	ForeignPrepared bool
}

// Status reads the state and says how the binding stands.
//
// spec: SPO-Xrelaybind-IF-021, SPO-Xrelaybind-OUT-097
func (s Service) Status(ctx context.Context) (Status, error) {
	st, err := s.Load(ctx)
	if err != nil {
		return Status{}, err
	}
	out := Status{Binding: st.Binding, Prepared: st.Prepared, Foreign: st.Foreign, ForeignPrepared: st.ForeignPrepared}
	if b := st.Binding; b != nil {
		left := b.Until - s.Clock.Now().Unix()
		out.Expired = left < 0
		out.RenewDue = left <= int64(RenewMargin/time.Second)
		out.DaysLeft = int(max(left, 0) / 86400)
	}
	return out, nil
}

package wallet

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// payVKeyType is the envelope type of a payment verification key.
const payVKeyType = "PaymentVerificationKeyShelley_ed25519"

var (
	// ErrNotPublicPaymentKey: the file is no payment verification key.
	ErrNotPublicPaymentKey = errors.New("not the public key of a payment account")
	// ErrSecretKeyFile: the file holds a signing key.
	ErrSecretKeyFile = errors.New("this file holds a SIGNING key, which is secret: nothing was stored. Only the public key is needed. If somebody sent you this file, tell them that the key is no longer secret")
	// ErrSharedNameTaken: the name is used.
	ErrSharedNameTaken = errors.New("this workspace already has an address under that name; nothing was changed")
	// ErrNoSharedWallet: no shared wallet has the name.
	ErrNoSharedWallet = errors.New("no shared wallet of that name is stored")
)

// ParsePaymentVKey reads the public key of a member and writes its envelope anew, so
// that no text of the file's maker reaches the store.
//
// spec: SPO-Xparty-PRE-302
func ParsePaymentVKey(b []byte) (key [32]byte, envelope []byte, err error) {
	e, err := pool.ParseEnvelope(b)
	if err != nil {
		return key, nil, fmt.Errorf("%w: %v", ErrNotPublicPaymentKey, err)
	}
	if strings.Contains(e.Type, "SigningKey") {
		return key, nil, ErrSecretKeyFile
	}
	raw, err := e.Key32()
	if err != nil || e.Type != payVKeyType {
		return key, nil, fmt.Errorf("%w: its type is %.60q", ErrNotPublicPaymentKey, e.Type)
	}
	key = [32]byte(raw)
	return key, paymentEnvelope(key), nil
}

func paymentEnvelope(key [32]byte) []byte {
	return pool.MarshalEnvelope(pool.Envelope{Type: payVKeyType, Description: "Payment Verification Key", CborHex: fmt.Sprintf("5820%x", key[:])})
}

// SharedWallets keeps the addresses that several keys spend from.
type SharedWallets struct {
	Store     ports.NamedStore
	NetworkID uint8
}

// PaymentKey returns the public payment key stored under name.
func (uc SharedWallets) PaymentKey(ctx context.Context, name string) (key [32]byte, envelope []byte, err error) {
	err = uc.Store.View(ctx, func(r ports.NamedReader) error {
		raw, err := r.Get(ports.NamedRef{Name: name, Kind: ports.AddrVKey})
		if err != nil {
			return fmt.Errorf("the public payment key of %s: %w", name, err)
		}
		key, envelope, err = ParsePaymentVKey(raw)
		return err
	})
	return key, envelope, err
}

// Create stores a wallet and its address, and replaces nothing.
//
// spec: SPO-Xparty-PRE-302
func (uc SharedWallets) Create(ctx context.Context, name string, w sharedwallet.Wallet) (chain.Address, error) {
	name, err := normalizeName(name)
	if err != nil {
		return "", err
	}
	addr, err := w.Address(uc.NetworkID)
	if err != nil {
		return "", err
	}
	return addr, uc.Store.Update(ctx, func(tx ports.NamedWriter) error {
		for _, k := range []ports.Kind{ports.AddrFile, ports.AddrVKey, ports.SharedWallet} {
			if ok, err := tx.Exists(ports.NamedRef{Name: name, Kind: k}); err != nil {
				return err
			} else if ok {
				return fmt.Errorf("%w: %s", ErrSharedNameTaken, name)
			}
		}
		if err := tx.Put(ports.NamedRef{Name: name, Kind: ports.SharedWallet}, w.Render()); err != nil {
			return err
		}
		return tx.Put(ports.NamedRef{Name: name, Kind: ports.AddrFile}, []byte(string(addr)+"\n"))
	})
}

// Get reads a wallet; its address is computed, never read.
func (uc SharedWallets) Get(ctx context.Context, name string) (w sharedwallet.Wallet, addr chain.Address, err error) {
	err = uc.Store.View(ctx, func(r ports.NamedReader) error {
		raw, err := r.Get(ports.NamedRef{Name: name, Kind: ports.SharedWallet})
		if errors.Is(err, ports.ErrNotFound) {
			return fmt.Errorf("%w: %s", ErrNoSharedWallet, name)
		}
		if err != nil {
			return err
		}
		w, err = sharedwallet.Parse(raw)
		return err
	})
	if err != nil {
		return w, "", err
	}
	addr, err = w.Address(uc.NetworkID)
	return w, addr, err
}

// SendShared pays lovelace out of a shared wallet. It is the payment workflow with
// one signature per named member; the signatures of members whose keys are elsewhere
// are collected (Pipeline.Collect).
type SendShared struct {
	Store     ports.NamedStore
	Utxos     ports.UtxoReader
	Params    ports.ProtocolParametersReader
	Tip       ports.TipReader
	Addresses ports.AddressInspector
	Handles   HandleResolver
	Pipeline  txflow.Pipeline
	NetworkID uint8
}

// SharedRequest is one payment.
type SharedRequest struct {
	Wallet, Destination, Amount string
	Signers                     []string
	Message                     []string
}

// Run builds the payment; every UTxO of the wallet is spent and the change, with
// every asset, returns to it.
//
// spec: SPO-Xparty-OUT-302
func (uc SendShared) Run(ctx context.Context, req SharedRequest) (txflow.Result, error) {
	amount, err := txbuild.ParseAmount(req.Amount)
	if err != nil {
		return txflow.Result{}, err
	}
	name, err := normalizeName(req.Wallet)
	if err != nil {
		return txflow.Result{}, err
	}
	w, src, err := SharedWallets{Store: uc.Store, NetworkID: uc.NetworkID}.Get(ctx, name)
	if err != nil {
		return txflow.Result{}, err
	}
	signers, err := w.Signers(req.Signers)
	if err != nil {
		return txflow.Result{}, err
	}
	var dst resolved
	if err := uc.Store.View(ctx, func(r ports.NamedReader) (err error) {
		dst, err = SendLovelaces{Addresses: uc.Addresses, Handles: uc.Handles}.resolveDestination(r, req.Destination)
		return err
	}); err != nil {
		return txflow.Result{}, err
	}
	if dst, err = resolveHandle(ctx, uc.Handles, dst); err != nil {
		return txflow.Result{}, err
	}
	info, err := uc.Addresses.InspectAddress(dst.addr)
	if err != nil || !info.Kind.IsPayment() {
		return txflow.Result{}, fmt.Errorf("%w: %s", ErrBadDestination, dst.name)
	}
	if info.NetworkID != uc.NetworkID {
		return txflow.Result{}, fmt.Errorf("%w: the destination %s", ErrNetworkMismatch, dst.name)
	}
	var slots []txflow.Slot
	for _, m := range signers {
		env := paymentEnvelope(m.Key)
		id, err := ports.IdentityOfVKey(custody.RolePayment, env)
		if err != nil {
			return txflow.Result{}, err
		}
		slots = append(slots, txflow.Slot{Label: m.Name, Name: m.Name, Key: custody.KeyRef{Role: custody.RolePayment, Identity: id}, Hash: m.Hash(), VKey: env})
	}
	tip, err := uc.Tip.Tip(ctx)
	if err != nil {
		return txflow.Result{}, fmt.Errorf("current slot: %w", err)
	}
	ttl, err := txbuild.TTL(tip, 0)
	if err != nil {
		return txflow.Result{}, err
	}
	utxos, err := uc.Utxos.Utxos(ctx, src)
	if err != nil {
		return txflow.Result{}, fmt.Errorf("the UTxOs of %s: %w", name, err)
	}
	params, err := uc.Params.ProtocolParameters(ctx)
	if err != nil {
		return txflow.Result{}, fmt.Errorf("protocol parameters: %w", err)
	}
	if params.ProtocolMajor < 7 {
		return txflow.Result{}, ErrProtocolTooOld
	}
	inputs, err := txbuild.SelectAll.Select(utxos)
	if err != nil {
		return txflow.Result{}, fmt.Errorf("%s: %w", name, err)
	}
	draft, err := txbuild.NewDraft(src, dst.addr, amount, inputs, req.Message)
	if err != nil {
		return txflow.Result{}, err
	}
	draft.SpendScripts = [][]byte{w.ScriptJSON()}
	n := uint(len(slots))
	prep, err := uc.Pipeline.PrepareWith(draft, slots, n, txflow.PrepareOptions{})
	if err != nil {
		return txflow.Result{}, mapPipelineErr(err)
	}
	res, err := uc.Pipeline.Execute(ctx, txflow.Input{Draft: draft, Params: params, TTL: ttl, Prepared: prep, Witnesses: n,
		Summary: ports.TxSummary{Kind: "shared wallet payment", Source: name, SourceAddr: src, Destination: dst.name, DestAddr: dst.addr, Amount: amount.String()},
		Queued: ports.QueuedTx{Type: "Transaction", FromName: name, FromAddr: src, ToName: dst.name, ToAddr: dst.addr,
			Description: fmt.Sprintf("signed utxo-transaction from '%s' to '%s'", name, dst.name)}})
	return res, mapPipelineErr(err)
}

package wallet

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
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
	e, err := keyfile.ParseEnvelope(b)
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
	return keyfile.MarshalEnvelope(keyfile.Envelope{Type: payVKeyType, Description: "Payment Verification Key", CborHex: fmt.Sprintf("5820%x", key[:])})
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

// MemberSlots are the signatures of members: one each, with the payment key.
func MemberSlots(signers []sharedwallet.Member) ([]txflow.Slot, error) {
	var slots []txflow.Slot
	for _, m := range signers {
		env := paymentEnvelope(m.Key)
		id, err := keyport.IdentityOfVKey(custody.RolePayment, env)
		if err != nil {
			return nil, err
		}
		slots = append(slots, txflow.Slot{Label: m.Name, Name: m.Name, Key: custody.KeyRef{Role: custody.RolePayment, Identity: id}, Hash: m.Hash(), VKey: env})
	}
	return slots, nil
}

// SendShared pays lovelace or native assets out of a shared wallet. It is the payment workflow with
// one signature per named member; the signatures of members whose keys are elsewhere
// are collected (Pipeline.Collect), and then more members can be asked than must sign.
type SendShared struct {
	Store     ports.NamedStore
	Utxos     chainport.UtxoReader
	Params    chainport.ProtocolParametersReader
	Tip       chainport.TipReader
	Addresses chainport.AddressInspector
	Handles   HandleResolver
	Pipeline  txflow.Pipeline
	NetworkID uint8
}

// SharedRequest is one payment.
type SharedRequest struct {
	Wallet, Destination string
	// Amount is lovelace. With Assets it is the least to go along with them, and empty
	// is what the ledger asks for.
	Amount string
	// Assets are the native assets to send.
	Assets  []assets.Selection
	Signers []string
	Message []string
}

// Run builds the payment; every UTxO of the wallet is spent and the change, with
// every asset, returns to it.
//
// spec: SPO-Xparty-OUT-302
func (uc SendShared) Run(ctx context.Context, req SharedRequest) (txflow.Result, error) {
	amount, along, err := sharedAmount(req)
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
	pick := w.Signers
	if uc.Pipeline.Collect != nil {
		pick = w.Asked
	}
	signers, err := pick(req.Signers)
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
	slots, err := MemberSlots(signers)
	if err != nil {
		return txflow.Result{}, err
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
	kind, what := "shared wallet payment", amount.String()
	var draft txbuild.Draft
	if len(req.Assets) == 0 {
		draft, err = txbuild.NewDraft(src, dst.addr, amount, inputs, req.Message)
	} else {
		var send []chain.AssetAmount
		if send, err = uc.assetsOf(ctx, req.Assets, inputs); err != nil {
			return txflow.Result{}, err
		}
		kind, what = "shared wallet asset payment", fmt.Sprintf("%d asset type(s)", len(send))
		draft, err = txbuild.NewSendAssetsDraft(src, dst.addr, along, send, inputs, req.Message)
	}
	if err != nil {
		return txflow.Result{}, err
	}
	draft.SpendScripts = [][]byte{w.ScriptJSON()}
	draft.HeldBack = txbuild.HeldBack(utxos)
	n := uint(w.Required)
	prep, err := uc.Pipeline.PrepareWith(draft, slots, n, txflow.PrepareOptions{Needed: n})
	if err != nil {
		return txflow.Result{}, mapPipelineErr(err)
	}
	res, err := uc.Pipeline.Execute(ctx, txflow.Input{Draft: draft, Params: params, TTL: ttl, Prepared: prep, Witnesses: n,
		Summary: txport.TxSummary{Kind: kind, Source: name, SourceAddr: src, Destination: dst.name, DestAddr: dst.addr, Amount: what},
		Queued: txport.QueuedTx{Type: "Transaction", FromName: name, FromAddr: src, ToName: dst.name, ToAddr: dst.addr,
			Description: fmt.Sprintf("signed utxo-transaction from '%s' to '%s'", name, dst.name)}})
	return res, mapPipelineErr(err)
}

// sharedAmount reads the amount of a payment: lovelace, or what goes along with assets.
func sharedAmount(req SharedRequest) (amount txbuild.Amount, along chain.Lovelace, err error) {
	if len(req.Assets) == 0 {
		amount, err = txbuild.ParseAmount(req.Amount)
		return amount, 0, err
	}
	if req.Amount == "" {
		return amount, 0, nil
	}
	if amount, err = txbuild.ParseAmount(req.Amount); err != nil {
		return amount, 0, err
	}
	along, ok := amount.Exact()
	if !ok {
		return amount, 0, fmt.Errorf("%w: with assets the amount is a number of lovelace", txbuild.ErrBadAmount)
	}
	return amount, along, nil
}

// assetsOf resolves what the operator named to assets that the inputs hold.
//
// spec: SPO-Xparty-OUT-601
func (uc SendShared) assetsOf(ctx context.Context, named []assets.Selection, inputs []chain.Utxo) ([]chain.AssetAmount, error) {
	sels := append([]assets.Selection(nil), named...)
	if err := uc.Store.View(ctx, func(r ports.NamedReader) (err error) {
		for i, s := range sels {
			if s.Kind == assets.KindFile {
				if sels[i], err = resolveAssetFile(r, s); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	total, err := txbuild.TotalOf(inputs)
	if err != nil {
		return nil, err
	}
	plan, err := assets.Resolve(sels, assets.HeldAssets(total.Assets), nil, false)
	if err != nil {
		return nil, err
	}
	if len(plan.Send) == 0 {
		return nil, txbuild.ErrNothingToSend
	}
	return plan.Send, nil
}

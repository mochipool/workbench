package ownproof

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
)

// A revoke withdraws what the wallet key said of a device: of this one, of
// another that is lost, or of every one (SPO-Xmail-IF-011). It is signed by the
// wallet key as a binding is, and the caller sends it to the peers. The binding
// this device holds is dropped when the revoke covers it, and its next binding
// starts later (NotBefore).

// notBefore is the time a revoke made now says: now, or the start of this
// device's own binding when that is later (a binding made just after an earlier
// revoke starts a second after it), so that the revoke covers it.
func (s Service) notBefore(st State, t proofsign.RevokeTarget) int64 {
	nb := s.Clock.Now().Unix()
	if b := st.Binding; b != nil && (t.All || t.Device == s.Device) {
		nb = max(nb, b.From)
	}
	return nb
}

// revoked records a verified revoke of this device's own making.
func (s Service) revoked(st *State, r proofsign.RevokeResult) {
	device := r.Revoke.Device
	if r.Revoke.All {
		device = s.Device
	}
	if st.NotBefore == nil {
		st.NotBefore = map[party.Fingerprint]int64{}
	}
	if len(st.NotBefore) >= MaxNotBefores-1 && device != s.Device {
		return // the entry of another device only spares that device a refusal; it is not kept
	}
	st.NotBefore[device] = walletproof.MergeTombstone(max(st.NotBefore[device], 0), r.Revoke.NotBefore)
	if b := st.Binding; b != nil && device == s.Device && party.WalletKey(r.WalletKey) == b.WalletKey && b.From <= r.Revoke.NotBefore {
		st.Binding = nil
	}
}

// Revoke signs a revoke with a key of the vault and records it. A key that is a
// pool id this workspace knows is refused before anything is signed.
//
// spec: SPO-Xmail-IF-011
func (s Service) Revoke(ctx context.Context, key proofkey.WalletKey, target proofsign.RevokeTarget) (proofsign.RevokeResult, error) {
	if err := s.checkNotPool(ctx, key.KeyHash()); err != nil {
		return proofsign.RevokeResult{}, err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return proofsign.RevokeResult{}, err
	}
	res, err := s.Sign.SignWalletRevoke(ctx, key, target, s.notBefore(st, target))
	if err != nil {
		return proofsign.RevokeResult{}, err
	}
	return res, s.update(ctx, func(st *State) error { s.revoked(st, res); return nil })
}

// PrintRevoke prepares a revoke for an external wallet and stores the prepared
// request, replacing any earlier one.
//
// spec: SPO-Xmail-IF-011
func (s Service) PrintRevoke(ctx context.Context, w proofsign.ExternalWallet, target proofsign.RevokeTarget) (proofsign.Prepared, error) {
	if _, err := s.CheckExternal(ctx, w); err != nil {
		return proofsign.Prepared{}, err
	}
	st, err := s.Load(ctx)
	if err != nil {
		return proofsign.Prepared{}, err
	}
	p, err := s.Sign.PrepareRevoke(ctx, w, target, s.notBefore(st, target))
	if err != nil {
		return proofsign.Prepared{}, err
	}
	return p, s.update(ctx, func(st *State) error { st.Prepared = &p; return nil })
}

// ImportRevoke verifies the external wallet's answer to the request printed last,
// records the revoke and clears the request.
//
// spec: SPO-Xmail-IF-011
func (s Service) ImportRevoke(ctx context.Context, sign1, coseKey []byte) (proofsign.RevokeResult, error) {
	p, err := s.prepared(ctx, proofsign.PreparedRevokeKind)
	if err != nil {
		return proofsign.RevokeResult{}, err
	}
	got, err := s.Sign.ImportRevoke(ctx, p, sign1, coseKey)
	if err != nil {
		return proofsign.RevokeResult{}, err
	}
	if err := s.checkNotPool(ctx, got.WalletKey); err != nil {
		return proofsign.RevokeResult{}, err
	}
	return got.RevokeResult, s.update(ctx, func(st *State) error {
		s.revoked(st, got.RevokeResult)
		st.Prepared = nil
		return nil
	})
}

// RevokeByDevice withdraws every wallet proof made for this device with the
// device's own key, for an operator whose wallet key is lost or out of reach. sign
// is the identity's (partyport.LocalIdentity.SignDeviceRevoke). The binding held is
// dropped whatever key signed it, and the next one starts later. No key history is
// asked: no wallet key takes part.
//
// spec: SPO-Xmail-IF-061
func (s Service) RevokeByDevice(ctx context.Context, sign func(notBefore int64) ([64]byte, error)) (party.DeviceRevoke, error) {
	st, err := s.Load(ctx)
	if err != nil {
		return party.DeviceRevoke{}, err
	}
	out := party.DeviceRevoke{NotBefore: s.notBefore(st, proofsign.RevokeTarget{Device: s.Device})}
	if out.Signature, err = sign(out.NotBefore); err != nil {
		return party.DeviceRevoke{}, err
	}
	return out, s.update(ctx, func(st *State) error {
		if st.NotBefore == nil {
			st.NotBefore = map[party.Fingerprint]int64{}
		}
		st.NotBefore[s.Device] = walletproof.MergeTombstone(max(st.NotBefore[s.Device], 0), out.NotBefore)
		if b := st.Binding; b != nil && b.From <= out.NotBefore {
			st.Binding = nil
		}
		return nil
	})
}

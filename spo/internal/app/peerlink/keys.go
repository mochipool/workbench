package peerlink

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// ErrNoNodeKey: the workspace holds no tunnel node key, and the caller did not
// ask for one: a key that no identity publishes admits nobody.
var ErrNoNodeKey = errors.New("this identity has no tailcat node key, so it cannot open a session (it can exchange files: spo outbox export, spo inbox import)")

// EnsureLinkKeys makes sure that the workspace holds the keys of this device's
// tunnel: the node key, and the pre-shared key its address names. It looks and
// writes in one transaction, so of two devices of one workspace that both start,
// the second finds the key of the first and keeps it: a key replaced after an
// address or an identity named it would cut off every peer that has it.
type EnsureLinkKeys struct {
	Store ports.NamedStore
	Keys  peerport.KeyMaker
}

// LinkKeysRequest is what is made when it is absent.
type LinkKeysRequest struct {
	// NewNode makes a node key when there is none; without it that is
	// ErrNoNodeKey. Only a caller that puts the key in an identity asks for it.
	NewNode bool
	// PSK makes the pre-shared key when there is none.
	PSK bool
}

// Run never replaces a key that is there.
//
// spec: SPO-Xpeerlink-INV-401
func (uc EnsureLinkKeys) Run(ctx context.Context, req LinkKeysRequest) error {
	node, psk := peerport.OwnNodeKey, peerport.OwnPSK
	missing := func(r ports.NamedReader) (out []ports.NamedRef, err error) {
		have, err := r.Exists(node)
		if err != nil {
			return nil, err
		}
		if !have && !req.NewNode {
			return nil, ErrNoNodeKey
		}
		if !have {
			out = append(out, node)
		}
		if req.PSK {
			if have, err = r.Exists(psk); err != nil {
				return nil, err
			}
			if !have {
				out = append(out, psk)
			}
		}
		return out, nil
	}
	// Most runs find both keys and need no write; what this read finds absent is
	// looked at again in the transaction that writes.
	var need []ports.NamedRef
	if err := uc.Store.View(ctx, func(r ports.NamedReader) (err error) { need, err = missing(r); return err }); err != nil || len(need) == 0 {
		return err
	}
	return uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		need, err := missing(w)
		if err != nil {
			return err
		}
		for _, ref := range need {
			k, err := uc.Keys.NewLinkKey()
			if err != nil {
				return err
			}
			err = w.PutSecret(ref, k)
			k.Destroy()
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// StoreLinkAddress keeps the address that was chosen for this device, which its peers
// put in their settings. An address is chosen over the network, so before the
// transaction.
type StoreLinkAddress struct{ Store ports.NamedStore }

// Run stores the address, and with renew also psk, the new pre-shared key that it
// names: the two change together. Without renew an address that another device of the
// workspace stored in the meantime stays, because an invitation may name it already;
// stored is then false.
//
// spec: SPO-Xpeerlink-INV-820
func (uc StoreLinkAddress) Run(ctx context.Context, addr, psk *ports.Secret, renew bool) (stored bool, err error) {
	err = uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		stored = false
		if renew {
			if err := w.PutSecret(peerport.OwnPSK, psk); err != nil {
				return err
			}
		} else if have, err := w.Exists(peerport.OwnAddress); err != nil || have {
			return err
		}
		stored = true
		return w.PutSecret(peerport.OwnAddress, addr)
	})
	return stored && err == nil, err
}

package cli

import (
	"context"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// boundKey names the key of this workspace that this device's own wallet proof
// was signed with (spo party bind), and its role, to offer it where a peer asks
// for a proof. It reads public keys only. Without a binding that still holds, or
// without that key here, it gives nothing: no other wallet is ever suggested.
//
// spec: SPO-Xwalletproof-OUT-881
func (r *partyRun) boundKey(ctx context.Context) (name, role string) {
	st, err := r.ownProof(ctx)
	if err != nil || st.Binding == nil || st.Expired {
		return "", ""
	}
	lister, ok := r.s.Store.(ports.SourceLister)
	if !ok {
		return "", ""
	}
	listing, err := lister.List(ctx)
	if err != nil {
		return "", ""
	}
	for _, e := range listing.Entries {
		role := ""
		switch e.Ref.Kind {
		case ports.AddrVKey:
			role = "payment"
		case ports.StakingVKey:
			role = "stake"
		default:
			continue
		}
		k, err := r.vaultKey(ctx, e.Ref.Name, role)
		if err != nil || party.WalletKey(k.KeyHash()) != st.Binding.WalletKey {
			continue
		}
		return strings.TrimSuffix(strings.TrimSuffix(e.Ref.Name, ".payment"), ".staking"), role
	}
	return "", ""
}

// proveArgs are the flags that answer with the bound key.
func (r *partyRun) proveArgs(ctx context.Context) []string {
	name, role := r.boundKey(ctx)
	switch {
	case name == "":
		return nil
	case role == "stake":
		return []string{"--key=" + name, "--role=stake"}
	}
	return []string{"--key=" + name}
}

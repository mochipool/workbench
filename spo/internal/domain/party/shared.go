package party

import (
	"fmt"
	"slices"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// SharedWallet is a shared wallet that this signer has stored: the hash of its script,
// worked out from the public keys that the signer compared with the other members when
// it made the wallet. Nothing in it comes from a request.
type SharedWallet struct {
	Name     string
	Address  string
	Script   [28]byte
	Required int
	Members  [][28]byte
}

// SharedFlow is the money of a shared wallet that a body moves. It is there only when
// the key asked for is a payment key of a member of that wallet.
type SharedFlow struct {
	Name     string
	Address  string
	Script   [28]byte
	Required int
	Members  int
	Inputs   int
	// InputLovelace is what is spent of it, BackLovelace what returns to its address,
	// and NetLovelace the difference, the fee included. Negative arrives.
	InputLovelace, BackLovelace uint64
	NetLovelace                 int64
	NetAssets                   []NetAsset
}

// AddressScript is the script hash of the payment part of a bech32 address; ok is
// false when that part is not plainly a script.
func AddressScript(addr string) (h [28]byte, ok bool) {
	_, b, err := chain.Bech32Decode(addr)
	if err != nil || len(b) < 29 {
		return h, false
	}
	switch b[0] >> 4 {
	case 1, 3, 5, 7:
		return [28]byte(b[1:29]), true
	}
	return h, false
}

// sharedWallet is the wallet of this signer whose money an input is, when the key asked
// for may sign for it: a payment key of a member. nil for every other script, and for
// every other key role, whose witness has nothing to do with a payment. The address is
// compared whole: a wallet with a stake part and one without have the same script.
func (f FlowFacts) sharedWallet(r ResolvedInput) *SharedWallet {
	if f.Role != custody.RolePayment || !r.Script {
		return nil
	}
	for i, w := range f.Shared {
		if w.Address == r.Address && slices.Contains(w.Members, f.Key) {
			return &f.Shared[i]
		}
	}
	return nil
}

// isSharedAddress reports the address of one of this signer's own shared wallets.
func (f FlowFacts) isSharedAddress(a string) bool {
	return slices.ContainsFunc(f.Shared, func(w SharedWallet) bool { return w.Address == a })
}

// onlyAPayment lists what a body that spends a shared wallet has beside a payment. A
// member's one signature authorises everything in the body that names the key or a
// script with the key in it, so over the party protocol such a body is a payment and
// nothing else: no foreign money that would make another's transaction of it, no money
// of the member's own (that is signed for by file, and no wallet needs it), and no
// certificate, withdrawal, vote, mint (whose policy the key could be in), governance
// action, Plutus script or gift to the treasury.
//
// spec: SPO-Xparty-SEC-604
func onlyAPayment(v txview.TxView, foreign, own int) []string {
	var out []string
	add := func(n int, what string) {
		if n > 0 {
			out = append(out, fmt.Sprintf("%d %s beside the money of a shared wallet", n, what))
		}
	}
	add(foreign, "input(s) that are neither the wallet's nor yours")
	add(own, "input(s) of your own money")
	add(len(v.Certificates), "certificate(s)")
	add(len(v.Withdrawals), "withdrawal(s)")
	add(len(v.Votes), "vote(s)")
	add(len(v.Proposals), "governance action(s)")
	add(len(v.Mint), "minted or burned token(s)")
	add(len(v.RequiredSigners), "required signer(s)")
	add(len(v.CollateralInputs)+len(v.ReferenceInputs), "collateral or reference input(s)")
	if v.ScriptDataHash != nil {
		add(1, "Plutus script")
	}
	if v.Donation != nil {
		add(1, "gift to the treasury")
	}
	return out
}

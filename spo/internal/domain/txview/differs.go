package txview

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
)

// Differs names the first part in which two views of a transaction body differ,
// or returns "" when they are the same transaction. Every field of TxView is
// compared. What the ledger encodes as a set or a map (the inputs, the
// collateral and reference inputs, the required signers, the withdrawals, the
// mint, the votes, the assets of an output and the owners of a pool) is compared
// whatever its order, because a canonical encoding may reorder it; the outputs,
// the certificates and the proposals are compared in order. It is how a body that
// a device tool brought to its canonical form is held to the body that was built
// (SPO-Xcustody-SEC-993).
func Differs(a, b TxView) string {
	a, b = canonical(a), canonical(b)
	for _, f := range []struct {
		name string
		x, y any
	}{
		{"inputs", a.Inputs, b.Inputs},
		{"outputs", a.Outputs, b.Outputs},
		{"fee", a.Fee, b.Fee},
		{"validity end (TTL)", a.TTL, b.TTL},
		{"validity start", a.ValidFrom, b.ValidFrom},
		{"certificates", a.Certificates, b.Certificates},
		{"withdrawals", a.Withdrawals, b.Withdrawals},
		{"mint", a.Mint, b.Mint},
		{"auxiliary-data hash", a.AuxDataHash, b.AuxDataHash},
		{"script-data hash", a.ScriptDataHash, b.ScriptDataHash},
		{"required signers", a.RequiredSigners, b.RequiredSigners},
		{"network id", a.NetworkID, b.NetworkID},
		{"collateral inputs", a.CollateralInputs, b.CollateralInputs},
		{"collateral return", a.CollateralReturn, b.CollateralReturn},
		{"total collateral", a.TotalCollateral, b.TotalCollateral},
		{"reference inputs", a.ReferenceInputs, b.ReferenceInputs},
		{"votes", a.Votes, b.Votes},
		{"proposals", a.Proposals, b.Proposals},
		{"treasury value", a.TreasuryValue, b.TreasuryValue},
		{"donation", a.Donation, b.Donation},
	} {
		if !sameValue(f.x, f.y) {
			return f.name
		}
	}
	return ""
}

// sameValue compares two values of the view by their encoding: the view holds
// only numbers, strings, bytes, booleans, pointers to them and lists of
// structs of them, so equal encodings are equal values. A value that cannot be
// encoded is never the same.
func sameValue(x, y any) bool {
	a, errA := json.Marshal(x)
	b, errB := json.Marshal(y)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// comparedFields is how many fields of TxView Differs compares; a test holds it
// to the struct, so a field added later is not left out.
const comparedFields = 20

func inputOrder(x, y ViewInput) int {
	if c := bytes.Compare(x.TxID[:], y.TxID[:]); c != 0 {
		return c
	}
	return cmp.Compare(x.Index, y.Index)
}

func assetOrder(x, y ViewAsset) int {
	if c := bytes.Compare(x.Policy[:], y.Policy[:]); c != 0 {
		return c
	}
	if c := bytes.Compare(x.Name, y.Name); c != 0 {
		return c
	}
	return cmp.Compare(x.Quantity, y.Quantity)
}

// sorted is a sorted copy, nil for an empty list.
func sorted[T any](s []T, order func(x, y T) int) []T {
	if len(s) == 0 {
		return nil
	}
	return slices.SortedStableFunc(slices.Values(s), order)
}

func emptyNil[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

func canonicalOutput(o ViewOutput) ViewOutput {
	o.Assets = sorted(o.Assets, assetOrder)
	return o
}

// canonical is a copy of v with every set in one order and every empty list nil.
func canonical(v TxView) TxView {
	v.Inputs = sorted(v.Inputs, inputOrder)
	v.CollateralInputs = sorted(v.CollateralInputs, inputOrder)
	v.ReferenceInputs = sorted(v.ReferenceInputs, inputOrder)
	v.RequiredSigners = sorted(v.RequiredSigners, func(x, y [28]byte) int { return bytes.Compare(x[:], y[:]) })
	v.Withdrawals = sorted(v.Withdrawals, func(x, y ViewWithdrawal) int {
		return cmp.Or(cmp.Compare(x.Account, y.Account), cmp.Compare(x.Network, y.Network), cmp.Compare(x.Lovelace, y.Lovelace))
	})
	v.Mint = sorted(v.Mint, assetOrder)
	v.Votes = sorted(v.Votes, func(x, y ViewVote) int {
		return cmp.Or(cmp.Compare(x.Voter, y.Voter), bytes.Compare(x.ActionTx[:], y.ActionTx[:]), cmp.Compare(x.ActionIx, y.ActionIx), cmp.Compare(x.Vote, y.Vote))
	})
	outs := make([]ViewOutput, len(v.Outputs))
	for i, o := range v.Outputs {
		outs[i] = canonicalOutput(o)
	}
	v.Outputs = emptyNil(outs)
	if v.CollateralReturn != nil {
		o := canonicalOutput(*v.CollateralReturn)
		v.CollateralReturn = &o
	}
	certs := make([]ViewCert, len(v.Certificates))
	for i, c := range v.Certificates {
		if c.PoolReg != nil {
			r := *c.PoolReg
			r.Owners = sorted(r.Owners, func(x, y [28]byte) int { return bytes.Compare(x[:], y[:]) })
			r.Relays = emptyNil(r.Relays)
			c.PoolReg = &r
		}
		certs[i] = c
	}
	v.Certificates = emptyNil(certs)
	props := make([]ViewProposal, len(v.Proposals))
	copy(props, v.Proposals)
	for i := range props {
		props[i].Action = emptyNil(props[i].Action)
	}
	v.Proposals = emptyNil(props)
	return v
}

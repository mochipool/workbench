package pool

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// What the holder of a witness file can be shown. A request over a session refuses a
// mint and a proposal, because their meaning is in something beside the body
// (txview.TxView.Undisplayable). A file carries that something: the policy script, the
// governance action, the constitution's guardrails script. Here it is held against
// the body, which is all that the signature covers, and what does not fit is refused.

// FileParts are the parts of a transaction that explain its body.
type FileParts struct {
	// Scripts are the native scripts (CBOR) of the witness set.
	Scripts [][]byte
	// Actions are the governance actions of the body, in the order of its proposals.
	Actions []governance.Action
	Plutus  txbuild.PlutusWitness
}

// ErrKeyNotNeeded: nothing in the transaction asks for the key it is to be signed with.
var ErrKeyNotNeeded = errors.New("nothing in the transaction needs this key")

// PolicyScript returns the native script that hashes to a policy id.
func (p FileParts) PolicyScript(policy [28]byte) (nativescript.Script, bool) {
	return p.scriptOf(policy)
}

// StakeScript returns the native script behind a script stake credential.
func (p FileParts) StakeScript(hash [28]byte) (nativescript.Script, bool) { return p.scriptOf(hash) }

func (p FileParts) scriptOf(want [28]byte) (nativescript.Script, bool) {
	for _, raw := range p.Scripts {
		if nativescript.Hash(0, raw) != want {
			continue
		}
		if s, err := nativescript.Parse(raw); err == nil {
			return s, true
		}
	}
	return nativescript.Script{}, false
}

// Explained returns the view without the parts that the file explains, so that what
// txview.TxView.Undisplayable still lists is what nobody can be shown:
//
//   - a mint, when the script of every policy is there and hashes to it;
//   - the proposals, when each governance action was decoded in full;
//   - the script data hash and the collateral, when the only Plutus scripts are the
//     guardrails scripts those proposals name, every script run is for a proposal, and
//     the body states how much of the collateral is at stake and where the rest goes.
//
// spec: SPO-Xparty-PRE-601
func (p FileParts) Explained(v txview.TxView) txview.TxView {
	if !slices.ContainsFunc(v.Mint, func(a txview.ViewAsset) bool { _, ok := p.PolicyScript(a.Policy); return !ok }) {
		v.Mint = nil
	}
	if len(v.Proposals) == 0 || len(v.Proposals) != len(p.Actions) {
		return v
	}
	v.Proposals = nil
	if v.ScriptDataHash != nil && len(v.CollateralInputs) > 0 && v.CollateralReturn != nil && len(v.CollateralReturn.Assets) == 0 &&
		v.CollateralReturn.DatumHash == nil && !v.CollateralReturn.InlineDatum && !v.CollateralReturn.ScriptRef &&
		v.TotalCollateral != nil && p.onlyGuardrails() {
		v.ScriptDataHash, v.CollateralInputs, v.CollateralReturn, v.TotalCollateral = nil, nil, nil, nil
	}
	return v
}

// onlyGuardrails reports whether the Plutus part is the guardrails scripts of the
// proposals and one run for each proposal that names one.
func (p FileParts) onlyGuardrails() bool {
	if len(p.Plutus.Scripts) == 0 || len(p.Plutus.Unknown) > 0 {
		return false
	}
	need := map[uint32][28]byte{}
	for i, a := range p.Actions {
		if g := guardrailsOf(a); g != nil {
			need[uint32(i)] = *g
		}
	}
	for _, h := range p.Plutus.Scripts {
		used := false
		for _, g := range need {
			used = used || g == h
		}
		if !used {
			return false
		}
	}
	for _, r := range p.Plutus.Redeemers {
		if _, ok := need[r.Index]; r.Tag != txbuild.RedeemProposing || !ok {
			return false
		}
		delete(need, r.Index)
	}
	return len(need) == 0
}

// guardrailsOf is the script that must run for an action. A new constitution names the
// script of the future, which does not run.
func guardrailsOf(a governance.Action) *[28]byte {
	if a.Kind == governance.TreasuryWithdrawals || a.Kind == governance.ParameterChange {
		return a.Guardrails
	}
	return nil
}

// CheckFile refuses a transaction that its signer cannot be shown in full, one that
// carries a script beside the body that nothing in the body explains, and one that
// sends treasury money to an account of another network.
//
// spec: SPO-Xparty-PRE-601, SPO-Xparty-SEC-601
func (p FileParts) CheckFile(v txview.TxView, network uint8) (undisplayable []string, err error) {
	undisplayable = p.Explained(v).Undisplayable()
	if v.ScriptDataHash == nil && !p.Plutus.Empty() {
		undisplayable = append(undisplayable, "a Plutus script that the body does not account for")
	}
	for _, a := range p.Actions {
		for _, w := range a.Withdrawals {
			hrp, _, err := chain.Bech32Decode(string(w.Account))
			if want := map[uint8]string{0: "stake_test", 1: "stake"}[network]; err != nil || hrp != want {
				return undisplayable, fmt.Errorf("%w: treasury withdrawal to %s", txview.ErrNetwork, w.Account)
			}
		}
	}
	return undisplayable, nil
}

// CheckNeeded refuses to use a governance or policy key for a transaction that does
// not name it. Those keys speak for others, for years: a signature of one over a
// transaction that has no use for it is a mistake, or somebody else's plan.
//
// spec: SPO-Xparty-SEC-602
func (p FileParts) CheckNeeded(v txview.TxView, role custody.Role, key [28]byte) error {
	id := hex.EncodeToString(key[:])
	cert := func(kinds ...string) bool {
		return slices.ContainsFunc(v.Certificates, func(c txview.ViewCert) bool {
			return slices.Contains(kinds, c.Kind) && c.Credential == "key:"+id
		})
	}
	vote := func(voter string) bool {
		return slices.ContainsFunc(v.Votes, func(x txview.ViewVote) bool { return x.Voter == voter+":"+id })
	}
	ok := true
	switch role {
	case custody.RoleDRep:
		ok = cert(txview.CertDRepRegistration, txview.CertDRepUpdate, txview.CertDRepDeregistration) || vote("drep-key")
	case custody.RoleCommitteeCold:
		ok = cert(txview.CertCommitteeAuthorize, txview.CertCommitteeResign)
	case custody.RoleCommitteeHot:
		ok = vote("committee-key")
	case custody.RolePolicy:
		ok = slices.ContainsFunc(v.Mint, func(a txview.ViewAsset) bool {
			s, found := p.PolicyScript(a.Policy)
			return found && slices.Contains(s.Keys(), nativescript.KeyHash(key))
		})
	}
	if !ok {
		return fmt.Errorf("%w: the %s key %s", ErrKeyNotNeeded, role, id)
	}
	return nil
}

// RoleOfSlot is the role that a slot's name asks for. A witness file states no role:
// its signer goes by the name, and by the word with which the holder names the key.
func RoleOfSlot(slot string) custody.Role {
	for _, r := range custody.Roles() {
		if s := r.SlotSuffix(); s != "" && len(slot) > len(s) && slot[len(slot)-len(s):] == s {
			return r
		}
	}
	return custody.RolePayment
}

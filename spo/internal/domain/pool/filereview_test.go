package pool

import (
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// A slot of a key that signs by file cannot be given to a party, whichever command
// asks: not when a collection is opened, not later, and not in a stored one that
// somebody changed.
//
// spec: SPO-Xparty-SEC-600
func TestSlotsOfKeysThatSignByFileGoToNoParty(t *testing.T) {
	r := newRig(t)
	peer := identity.Fingerprint{7}
	for _, role := range custody.Roles() {
		if !role.SignsElsewhere() {
			continue
		}
		// a pool's cold key may name its holder: that request travels as a file
		may := role == custody.RoleStake || role == custody.RolePoolCold
		open := func(fp identity.Fingerprint) (signing.Session, error) {
			return OpenCollection(signing.Session{ID: 1700000001, Type: signing.PoolRegistration, TTL: 1000, PayName: "pay", PayReturn: 100, Body: r.body, Slots: []signing.Slot{
				{Name: "pay", Role: custody.RolePayment, KeyHash: r.pay.hash()},
				{Name: "other" + role.SlotSuffix(), Role: role, KeyHash: r.owner.hash(), PartyFingerprint: fp}}})
		}
		_, err := open(peer)
		if (err == nil) != may {
			t.Errorf("%s: opened for a party: %v", role, err)
		}
		if !may && !errors.Is(err, signing.ErrByFileOnly) {
			t.Errorf("%s: %v", role, err)
		}
		c, err := open(identity.Fingerprint{})
		if err != nil {
			t.Fatal(role, err)
		}
		if _, err = c.Assign("other"+role.SlotSuffix(), peer); (err == nil) != may {
			t.Errorf("%s: assigned to a party: %v", role, err)
		}
	}
	// the stake part of a shared wallet is a stake slot of a script
	if err := (signing.Slot{Name: "bob", Role: custody.RoleStake, Script: true}).CheckParty(peer); !errors.Is(err, signing.ErrByFileOnly) {
		t.Errorf("a script's slot: %v", err)
	}
}

func polScript(k [28]byte) []byte {
	return nativescript.Script{Kind: nativescript.Sig, Key: nativescript.KeyHash(k)}.Encode()
}

// spec: SPO-Xparty-PRE-601
func TestExplainedLeavesWhatNobodyCanBeShown(t *testing.T) {
	mine, theirs := polScript([28]byte{1}), polScript([28]byte{2})
	mint := txview.TxView{Mint: []txview.ViewAsset{{Policy: nativescript.Hash(0, mine), Quantity: 5}}}
	left := func(v txview.TxView, p FileParts) []string {
		out, err := p.CheckFile(v, 0)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := left(mint, FileParts{Scripts: [][]byte{mine}}); len(got) != 0 {
		t.Errorf("an explained mint: %v", got)
	}
	if got := left(mint, FileParts{Scripts: [][]byte{theirs}}); !slices.Contains(got, "a mint") {
		t.Errorf("a mint under a script that is not there: %v", got)
	}
	two := mint
	two.Mint = append(slices.Clone(mint.Mint), txview.ViewAsset{Policy: nativescript.Hash(0, theirs), Quantity: 1})
	if got := left(two, FileParts{Scripts: [][]byte{mine}}); !slices.Contains(got, "a mint") {
		t.Errorf("a second mint without its script: %v", got)
	}

	g, hash, total := [28]byte{9}, [32]byte{1}, uint64(5)
	v := txview.TxView{Proposals: make([]txview.ViewProposal, 1), ScriptDataHash: &hash, CollateralInputs: make([]txview.ViewInput, 1),
		CollateralReturn: &txview.ViewOutput{Lovelace: 1}, TotalCollateral: &total}
	good := FileParts{Actions: []governance.Action{{Kind: governance.TreasuryWithdrawals, Guardrails: &g}},
		Plutus: txbuild.PlutusWitness{Scripts: [][28]byte{g}, Redeemers: []txbuild.Redeemer{{Tag: txbuild.RedeemProposing}}}}
	if got := left(v, good); len(got) != 0 {
		t.Errorf("a proposal with its guardrails: %v", got)
	}
	for name, change := range map[string]func(*txview.TxView, *FileParts){
		"another Plutus script": func(_ *txview.TxView, p *FileParts) { p.Plutus.Scripts = append(p.Plutus.Scripts, [28]byte{8}) },
		"a script that spends":  func(_ *txview.TxView, p *FileParts) { p.Plutus.Redeemers[0].Tag = txbuild.RedeemSpending },
		"a second run": func(_ *txview.TxView, p *FileParts) {
			p.Plutus.Redeemers = append(p.Plutus.Redeemers, txbuild.Redeemer{Tag: txbuild.RedeemProposing, Index: 1})
		},
		"no run":                 func(_ *txview.TxView, p *FileParts) { p.Plutus.Redeemers = nil },
		"datums":                 func(_ *txview.TxView, p *FileParts) { p.Plutus.Unknown = []string{"datums"} },
		"no stated collateral":   func(v *txview.TxView, _ *FileParts) { v.TotalCollateral = nil },
		"no return":              func(v *txview.TxView, _ *FileParts) { v.CollateralReturn = nil },
		"a proposal not decoded": func(v *txview.TxView, _ *FileParts) { v.Proposals = make([]txview.ViewProposal, 2) },
		"a reference input":      func(v *txview.TxView, _ *FileParts) { v.ReferenceInputs = make([]txview.ViewInput, 1) },
		"plutus without a hash":  func(v *txview.TxView, _ *FileParts) { v.ScriptDataHash = nil },
	} {
		vv, p := v, good
		p.Plutus.Scripts, p.Plutus.Redeemers = slices.Clone(good.Plutus.Scripts), slices.Clone(good.Plutus.Redeemers)
		change(&vv, &p)
		if got := left(vv, p); len(got) == 0 {
			t.Errorf("%s is not refused", name)
		}
	}
}

// spec: SPO-Xparty-SEC-601
func TestTreasuryMoneyForAnotherNetworkIsRefused(t *testing.T) {
	to := func(hrp string, head byte) chain.StakeAddress {
		s, err := chain.Bech32Encode(hrp, append([]byte{head}, make([]byte, 28)...))
		if err != nil {
			t.Fatal(err)
		}
		return chain.StakeAddress(s)
	}
	for _, c := range []struct {
		a  chain.StakeAddress
		ok bool
	}{{to("stake_test", 0xe0), true}, {to("stake", 0xe1), false}, {"stake_test1junk", false}} {
		p := FileParts{Actions: []governance.Action{{Kind: governance.TreasuryWithdrawals, Withdrawals: []governance.Withdrawal{{Account: c.a, Amount: 1}}}}}
		if _, err := p.CheckFile(txview.TxView{}, 0); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.a, err)
		}
	}
}

// A DRep, committee or policy key is not used for a transaction that has no use for it.
//
// spec: SPO-Xparty-SEC-602
func TestAuthorityKeysSignOnlyWhatNeedsThem(t *testing.T) {
	key, other := [28]byte{1}, [28]byte{2}
	k := func(h [28]byte) string { return hex.EncodeToString(h[:]) }
	cert := func(kind string, h [28]byte) txview.TxView {
		return txview.TxView{Certificates: []txview.ViewCert{{Kind: kind, Credential: "key:" + k(h)}}}
	}
	vote := func(voter string, h [28]byte) txview.TxView {
		return txview.TxView{Votes: []txview.ViewVote{{Voter: voter + ":" + k(h)}}}
	}
	scripts := FileParts{Scripts: [][]byte{polScript(key), polScript(other)}}
	mint := func(h [28]byte) txview.TxView {
		return txview.TxView{Mint: []txview.ViewAsset{{Policy: nativescript.Hash(0, polScript(h)), Quantity: 1}}}
	}
	for _, c := range []struct {
		name string
		role custody.Role
		v    txview.TxView
		ok   bool
	}{
		{"its registration", custody.RoleDRep, cert(txview.CertDRepRegistration, key), true},
		{"its retirement", custody.RoleDRep, cert(txview.CertDRepDeregistration, key), true},
		{"another DRep's", custody.RoleDRep, cert(txview.CertDRepRegistration, other), false},
		{"its vote", custody.RoleDRep, vote("drep-key", key), true},
		{"the vote of a committee key with the same hash", custody.RoleDRep, vote("committee-key", key), false},
		{"a payment", custody.RoleDRep, txview.TxView{}, false},
		{"its authorization", custody.RoleCommitteeCold, cert(txview.CertCommitteeAuthorize, key), true},
		{"its resignation", custody.RoleCommitteeCold, cert(txview.CertCommitteeResign, key), true},
		{"a vote", custody.RoleCommitteeCold, vote("committee-key", key), false},
		{"its vote", custody.RoleCommitteeHot, vote("committee-key", key), true},
		{"another member's", custody.RoleCommitteeHot, vote("committee-key", other), false},
		{"its mint", custody.RolePolicy, mint(key), true},
		{"a mint of another policy", custody.RolePolicy, mint(other), false},
		{"a payment", custody.RolePolicy, txview.TxView{}, false},
		{"anything", custody.RolePayment, txview.TxView{}, true},
	} {
		if err := scripts.CheckNeeded(c.v, c.role, key); (err == nil) != c.ok || err != nil && !errors.Is(err, ErrKeyNotNeeded) {
			t.Errorf("%s with the %s key: %v", c.name, c.role, err)
		}
	}
	for name, want := range map[string]custody.Role{"me.drep": custody.RoleDRep, "a.cc-cold": custody.RoleCommitteeCold, "a.cc-hot": custody.RoleCommitteeHot,
		"tok.policy": custody.RolePolicy, "p.node": custody.RolePoolCold, "o.staking": custody.RoleStake, "pay": custody.RolePayment, ".drep": custody.RolePayment} {
		if got := RoleOfSlot(name); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

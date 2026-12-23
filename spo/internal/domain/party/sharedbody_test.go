package party

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// The wallet of these tests: a shared wallet with its own stake part, its enterprise
// twin (the same script, no stake part), and the parts of its stake.
var (
	clubScript = [28]byte{0xc1, 0x0b}
	clubAddr   = mustStaked(clubScript)
	club       = SharedWallet{Name: "club", Address: clubAddr, Script: clubScript, Required: 2,
		Members: [][28]byte{{1}, {2}, {3}}}
	clubCred    = "script:" + hex.EncodeToString(clubScript[:])
	clubReward  = mustBech32("stake_test", append([]byte{0xf0}, clubScript[:]...))
	twinAddr    = mustBech32("addr_test", append([]byte{0x70}, clubScript[:]...))
	clubPool    = [28]byte{0x9a}
	allCertKind = []string{txview.CertStakeRegistration, txview.CertStakeDeregistration, txview.CertStakeDelegation,
		txview.CertPoolRegistration, txview.CertPoolRetirement, txview.CertVoteDelegation, txview.CertStakeVoteDelegation,
		txview.CertStakeRegDelegation, txview.CertVoteRegDelegation, txview.CertStakeVoteRegDeleg,
		txview.CertCommitteeAuthorize, txview.CertCommitteeResign, txview.CertDRepRegistration,
		txview.CertDRepDeregistration, txview.CertDRepUpdate}
)

func mustBech32(hrp string, b []byte) string {
	s, err := chain.Bech32Encode(hrp, b)
	if err != nil {
		panic(err)
	}
	return s
}

func mustStaked(h [28]byte) string {
	s, err := StakedScriptAddress(h, 0)
	if err != nil {
		panic(err)
	}
	return s
}

func regCert() txview.ViewCert {
	return txview.ViewCert{Kind: txview.CertStakeRegistration, Tag: 7, Credential: clubCred, Deposit: ptr(2_000_000)}
}

func poolCert() txview.ViewCert {
	return txview.ViewCert{Kind: txview.CertStakeDelegation, Tag: 2, Credential: clubCred, Pool: clubPool, HasPool: true}
}

func voteCert() txview.ViewCert {
	return txview.ViewCert{Kind: txview.CertVoteDelegation, Tag: 9, Credential: clubCred, DRep: "always-abstain"}
}

func deregCert() txview.ViewCert {
	return txview.ViewCert{Kind: txview.CertStakeDeregistration, Tag: 8, Credential: clubCred, Deposit: ptr(2_000_000)}
}

// stakeBody is a body of the club wallet with these certificates and withdrawals, its
// change back to the wallet.
func stakeBody(certs []txview.ViewCert, w ...txview.ViewWithdrawal) txview.TxView {
	return txview.TxView{Inputs: []txview.ViewInput{in(1, 0)}, Fee: 200_000,
		Outputs:      []txview.ViewOutput{{Address: clubAddr, Lovelace: 5_000_000}},
		Certificates: certs, Withdrawals: w}
}

func rewards(n uint64) txview.ViewWithdrawal {
	return txview.ViewWithdrawal{Account: clubReward, Lovelace: n}
}

// The table of certificates is closed: for every tag from 0 to 255 and every kind the
// decoder gives, a certificate on the wallet's own credential in the form that its
// kind has is accepted exactly when the pair is one of the four of SPO-Xparty-SEC-606
// (2 a delegation to a pool, 7 a registration with its deposit, 8 a deregistration
// with its refund, 9 a delegation of the votes). A pool's registration or retirement,
// a combined, a committee or a DRep certificate, and the forms 0 and 1, are refused
// though their credential is the wallet's.
// spec: SPO-Xparty-SEC-606
func TestSharedCertTable(t *testing.T) {
	if got := SharedCertTags(); !slices.Equal(got, []uint{2, 7, 8, 9}) {
		t.Fatalf("the table holds the tags %v, want [2 7 8 9]", got)
	}
	accepted := map[uint]string{2: txview.CertStakeDelegation, 7: txview.CertStakeRegistration,
		8: txview.CertStakeDeregistration, 9: txview.CertVoteDelegation}
	for tag := uint(0); tag < 256; tag++ {
		for _, kind := range allCertKind {
			c := txview.ViewCert{Kind: kind, Tag: tag, Credential: clubCred}
			certs := []txview.ViewCert{}
			switch kind {
			case txview.CertStakeRegistration:
				c.Deposit = ptr(2_000_000)
				certs = append(certs, c, poolCert()) // a registration comes with a delegation
			case txview.CertStakeDeregistration:
				c.Deposit = ptr(2_000_000)
				certs = append(certs, c)
			case txview.CertStakeDelegation:
				c.Pool, c.HasPool = clubPool, true
				certs = append(certs, c)
			case txview.CertVoteDelegation:
				c.DRep = "always-abstain"
				certs = append(certs, c)
			default:
				certs = append(certs, c)
			}
			_, why := SharedBodyOf(stakeBody(certs), club)
			want := accepted[tag] == kind
			if (len(why) == 0) != want {
				t.Errorf("tag %d, kind %s: accepted %v, want %v (%v)", tag, kind, len(why) == 0, want, why)
			}
		}
	}
}

// Every shape of SPO-Xparty-SEC-606 and SEC-607, and the bodies beside them that are
// refused: a second certificate smuggled in, another credential, a withdrawal to an
// address outside the wallet, a pool registration dressed as a stake action, and the
// parts that no shape has.
// spec: SPO-Xparty-SEC-604, SPO-Xparty-SEC-606, SPO-Xparty-SEC-607
func TestSharedBodyShapes(t *testing.T) {
	keyCred := "key:" + hex.EncodeToString(make([]byte, 28))
	otherCred := "script:" + hex.EncodeToString([]byte{0xee, 27: 0})
	out := func(v txview.TxView, addr string) txview.TxView {
		v.Outputs = append(v.Outputs, txview.ViewOutput{Address: addr, Lovelace: 1_000_000})
		return v
	}
	with := func(v txview.TxView, f func(*txview.TxView)) txview.TxView { f(&v); return v }
	on := func(c txview.ViewCert, cred string) txview.ViewCert { c.Credential = cred; return c }
	h := [32]byte{1}
	one := uint64(1)
	cases := []struct {
		name   string
		v      txview.TxView
		w      SharedWallet
		action SharedAction
		why    string // empty: accepted
	}{
		{"a payment", out(stakeBody(nil), other), club, SharedPayment, ""},
		{"a payment of the wallet without a stake part", out(stakeBody(nil), other), SharedWallet{Address: twinAddr, Script: clubScript}, SharedPayment, ""},
		{"a delegation to a pool", stakeBody([]txview.ViewCert{poolCert()}), club, SharedDelegation, ""},
		{"a delegation of the votes", stakeBody([]txview.ViewCert{voteCert()}), club, SharedDelegation, ""},
		{"both", stakeBody([]txview.ViewCert{poolCert(), voteCert()}), club, SharedDelegation, ""},
		{"a registration and a delegation", stakeBody([]txview.ViewCert{regCert(), poolCert()}), club, SharedDelegation, ""},
		{"a registration and both", stakeBody([]txview.ViewCert{regCert(), poolCert(), voteCert()}), club, SharedDelegation, ""},
		{"a withdrawal", stakeBody(nil, rewards(7_000_000)), club, SharedWithdrawal, ""},
		{"a deregistration", stakeBody([]txview.ViewCert{deregCert()}), club, SharedDeregistration, ""},

		{"a registration alone", stakeBody([]txview.ViewCert{regCert()}), club, "", "registers the stake address"},
		{"a registration after the delegation", stakeBody([]txview.ViewCert{poolCert(), regCert()}), club, "", "registers the stake address"},
		{"two registrations", stakeBody([]txview.ViewCert{regCert(), regCert(), poolCert()}), club, "", "registers the stake address"},
		{"a second delegation smuggled in", stakeBody([]txview.ViewCert{poolCert(), voteCert(), poolCert()}), club, "", "delegates a second time"},
		{"a second vote delegation", stakeBody([]txview.ViewCert{voteCert(), voteCert()}), club, "", "delegates a second time"},
		{"a delegation of a key credential smuggled in", stakeBody([]txview.ViewCert{poolCert(), on(voteCert(), keyCred)}), club, "", "not on the stake credential"},
		{"a delegation of another script", stakeBody([]txview.ViewCert{on(poolCert(), otherCred)}), club, "", "not on the stake credential"},
		{"a deregistration of another credential", stakeBody([]txview.ViewCert{on(deregCert(), keyCred)}), club, "", "not on the stake credential"},
		{"a deregistration and a delegation", stakeBody([]txview.ViewCert{deregCert(), poolCert()}), club, "", "a deregistration together with 1 other"},
		{"a deregistration that states no refund", stakeBody([]txview.ViewCert{with2(deregCert(), func(c *txview.ViewCert) { c.Deposit = nil })}), club, "", "not in the form"},
		{"a registration that states no deposit", stakeBody([]txview.ViewCert{with2(regCert(), func(c *txview.ViewCert) { c.Deposit = nil }), poolCert()}), club, "", "not in the form"},
		{"a vote delegation that names a pool", stakeBody([]txview.ViewCert{with2(voteCert(), func(c *txview.ViewCert) { c.HasPool = true })}), club, "", "not in the form"},
		{"a pool delegation that names no pool", stakeBody([]txview.ViewCert{with2(poolCert(), func(c *txview.ViewCert) { c.HasPool = false })}), club, "", "not in the form"},
		{"a delegation with an anchor", stakeBody([]txview.ViewCert{with2(poolCert(), func(c *txview.ViewCert) { c.Anchor = &txview.ViewAnchor{} })}), club, "", "fields that such a certificate does not have"},
		{"a pool registration dressed as a delegation", stakeBody([]txview.ViewCert{with2(poolCert(), func(c *txview.ViewCert) {
			c.PoolReg = &txview.ViewPoolRegistration{RewardAccount: clubReward}
		})}), club, "", "fields that such a certificate does not have"},
		{"a pool registration on the wallet's credential", stakeBody([]txview.ViewCert{{Kind: txview.CertPoolRegistration, Tag: 3, Credential: clubCred,
			PoolReg: &txview.ViewPoolRegistration{RewardAccount: clubReward}}}), club, "", "signs by file"},
		{"a pool retirement on the wallet's credential", stakeBody([]txview.ViewCert{{Kind: txview.CertPoolRetirement, Tag: 4, Credential: clubCred, Epoch: &one}}), club, "", "signs by file"},
		{"a delegation with a wrong kind for its tag", stakeBody([]txview.ViewCert{with2(poolCert(), func(c *txview.ViewCert) { c.Tag = 10 })}), club, "", "signs by file"},
		{"a combined certificate", stakeBody([]txview.ViewCert{{Kind: txview.CertStakeRegDelegation, Tag: 11, Credential: clubCred, Pool: clubPool, HasPool: true, Deposit: ptr(2_000_000)}}), club, "", "signs by file"},
		{"a legacy registration", stakeBody([]txview.ViewCert{{Kind: txview.CertStakeRegistration, Tag: 0, Credential: clubCred}, poolCert()}), club, "", "signs by file"},

		{"a withdrawal with a delegation", stakeBody([]txview.ViewCert{poolCert()}, rewards(7)), club, "", "a withdrawal together with 1 certificate"},
		{"a withdrawal with a deregistration", stakeBody([]txview.ViewCert{deregCert()}, rewards(7)), club, "", "a withdrawal together with 1 certificate"},
		{"two withdrawals", stakeBody(nil, rewards(7), rewards(8)), club, "", "2 withdrawals"},
		{"a withdrawal of nothing", stakeBody(nil, rewards(0)), club, "", "a withdrawal of nothing"},
		{"a withdrawal from another account", stakeBody(nil, txview.ViewWithdrawal{Account: mustBech32("stake_test", append([]byte{0xe0}, make([]byte, 28)...)), Lovelace: 7}), club, "", "not the reward account"},
		{"a withdrawal to an address outside the wallet", out(stakeBody(nil, rewards(7_000_000)), other), club, "", "output 2 goes to"},
		{"a withdrawal to the wallet's twin without a stake part", out(stakeBody(nil, rewards(7_000_000)), twinAddr), club, "", "output 2 goes to"},
		{"a refund to an address outside the wallet", out(stakeBody([]txview.ViewCert{deregCert()}), other), club, "", "output 2 goes to"},
		{"change of a delegation outside the wallet", out(stakeBody([]txview.ViewCert{poolCert()}), other), club, "", "output 2 goes to"},
		{"a stake action of the wallet without a stake part", stakeBody([]txview.ViewCert{poolCert()}), SharedWallet{Address: twinAddr, Script: clubScript}, "", "no stake part of its own script"},
		{"a stake action of no wallet", stakeBody([]txview.ViewCert{poolCert()}), SharedWallet{}, "", "no stake part of its own script"},

		{"a delegation with a fee at the limit", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.Fee = SharedStakeFeeLimit }), club, SharedDelegation, ""},
		{"a delegation with a fee above the limit", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.Fee = SharedStakeFeeLimit + 1 }), club, "", "a fee of 2000001 lovelace"},
		{"a withdrawal with a fee above the limit", with(stakeBody(nil, rewards(7)), func(v *txview.TxView) { v.Fee = 90_000_000 }), club, "", "signed by file"},
		{"a deregistration with a fee above the limit", with(stakeBody([]txview.ViewCert{deregCert()}), func(v *txview.TxView) { v.Fee = 90_000_000 }), club, "", "above the 2000000 lovelace"},
		{"a payment with a large fee", with(out(stakeBody(nil), other), func(v *txview.TxView) { v.Fee = 90_000_000 }), club, SharedPayment, ""},
		{"a delegation that returns nothing", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.Outputs = nil }), club, "", "returns nothing to it"},
		{"a withdrawal that returns nothing", with(stakeBody(nil, rewards(7)), func(v *txview.TxView) { v.Outputs = nil }), club, "", "returns nothing to it"},
		{"a vote beside a delegation", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.Votes = make([]txview.ViewVote, 1) }), club, "", "vote(s)"},
		{"a proposal beside a withdrawal", with(stakeBody(nil, rewards(7)), func(v *txview.TxView) { v.Proposals = make([]txview.ViewProposal, 1) }), club, "", "governance action(s)"},
		{"a mint beside a deregistration", with(stakeBody([]txview.ViewCert{deregCert()}), func(v *txview.TxView) { v.Mint = make([]txview.ViewAsset, 1) }), club, "", "minted"},
		{"a required signer beside a delegation", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.RequiredSigners = [][28]byte{{1}} }), club, "", "required signer"},
		{"collateral beside a delegation", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.CollateralInputs = []txview.ViewInput{in(2, 0)} }), club, "", "collateral"},
		{"a reference input beside a withdrawal", with(stakeBody(nil, rewards(7)), func(v *txview.TxView) { v.ReferenceInputs = []txview.ViewInput{in(2, 0)} }), club, "", "reference input"},
		{"a Plutus script beside a delegation", with(stakeBody([]txview.ViewCert{poolCert()}), func(v *txview.TxView) { v.ScriptDataHash = &h }), club, "", "Plutus script"},
		{"a gift to the treasury beside a deregistration", with(stakeBody([]txview.ViewCert{deregCert()}), func(v *txview.TxView) { v.Donation = &one }), club, "", "gift to the treasury"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, why := SharedBodyOf(c.v, c.w)
			if c.why == "" {
				if len(why) != 0 {
					t.Fatalf("refused: %v", why)
				}
				if b.Action != c.action {
					t.Fatalf("action %q, want %q", b.Action, c.action)
				}
				return
			}
			if len(why) == 0 {
				t.Fatalf("accepted as a %s: %+v", b.Action, b)
			}
			if !strings.Contains(strings.Join(why, "; "), c.why) {
				t.Fatalf("refused for %v, want a reason with %q", why, c.why)
			}
		})
	}
}

func with2(c txview.ViewCert, f func(*txview.ViewCert)) txview.ViewCert { f(&c); return c }

// What a stake action does is read from the body: the registration and its deposit, the
// pool, the DRep, the rewards and their account, the refund. The review shows these
// (SPO-Xparty-PR-608) and they are in the digest of the flow.
// spec: SPO-Xparty-PR-608
func TestSharedBodySays(t *testing.T) {
	b, why := SharedBodyOf(stakeBody([]txview.ViewCert{regCert(), poolCert(), voteCert()}), club)
	if len(why) != 0 || !b.Registers || b.Deposit != 2_000_000 || b.Pool == nil || *b.Pool != clubPool || b.DRep != "always-abstain" {
		t.Fatalf("delegation: %+v %v", b, why)
	}
	b, why = SharedBodyOf(stakeBody(nil, rewards(7_000_000)), club)
	if len(why) != 0 || b.Rewards != 7_000_000 || b.Account != clubReward {
		t.Fatalf("withdrawal: %+v %v", b, why)
	}
	b, why = SharedBodyOf(stakeBody([]txview.ViewCert{deregCert()}), club)
	if len(why) != 0 || b.Refund != 2_000_000 {
		t.Fatalf("deregistration: %+v %v", b, why)
	}
	f := memberFacts(true, resolvedClub())
	f.Shared = []SharedWallet{club}
	a, err := BuildFlow(stakeBody([]txview.ViewCert{poolCert()}), f)
	if err != nil {
		t.Fatal(err)
	}
	other := clubPool
	other[0]++
	v := stakeBody([]txview.ViewCert{poolCert()})
	v.Certificates[0].Pool = other
	o, err := BuildFlow(v, f)
	if err != nil {
		t.Fatal(err)
	}
	if a.Shared == nil || o.Shared == nil || a.Digest() == o.Digest() {
		t.Fatal("two delegations to two pools have one digest")
	}
}

// memberFacts are the facts of the club wallet's member 1, asked for its payment key.
func memberFacts(checked bool, inputs map[txview.ViewInput]ResolvedInput) FlowFacts {
	f := facts(checked, inputs)
	f.Role, f.Key, f.Shared = custody.RolePayment, [28]byte{1}, []SharedWallet{club}
	return f
}

func resolvedClub() map[txview.ViewInput]ResolvedInput {
	return map[txview.ViewInput]ResolvedInput{in(1, 0): {Address: clubAddr, Script: true, Lovelace: 10_000_000}}
}

// BuildFlow holds a stake action of the club wallet to the rule: one that the rule
// accepts has no script part left, every other is refused as a script's
// (RefuseScriptInput); the member's own input is refused beside it; a part on the
// wallet's stake credential of a body that does not spend the wallet is a script's; and
// while the inputs are not resolved the parts on the wallet's own stake credential are
// not refused yet, so that the request is kept unchecked (SPO-Xparty-INV-201) and the
// rule decides once they are.
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-607, SPO-Xparty-PR-004
func TestBuildFlowSharedStake(t *testing.T) {
	for _, v := range []txview.TxView{
		stakeBody([]txview.ViewCert{regCert(), poolCert(), voteCert()}),
		stakeBody(nil, rewards(7_000_000)),
		stakeBody([]txview.ViewCert{deregCert()}),
	} {
		fl, err := BuildFlow(v, memberFacts(true, resolvedClub()))
		if err != nil {
			t.Fatal(err)
		}
		if len(fl.ScriptParts) != 0 || fl.Shared == nil || fl.Shared.Does.Action == SharedPayment {
			t.Fatalf("%+v: script parts %v, shared %+v", v.Certificates, fl.ScriptParts, fl.Shared)
		}
	}
	refused := map[string]struct {
		v      txview.TxView
		inputs map[txview.ViewInput]ResolvedInput
	}{
		"a smuggled second certificate": {stakeBody([]txview.ViewCert{poolCert(), poolCert()}), resolvedClub()},
		"the member's own input": {with3(stakeBody([]txview.ViewCert{poolCert()}), in(2, 0)),
			map[txview.ViewInput]ResolvedInput{in(1, 0): resolvedClub()[in(1, 0)], in(2, 0): {Own: true, Address: mine, Lovelace: 1}}},
		"a stranger's input": {with3(stakeBody([]txview.ViewCert{poolCert()}), in(2, 0)),
			map[txview.ViewInput]ResolvedInput{in(1, 0): resolvedClub()[in(1, 0)], in(2, 0): {Address: other, Lovelace: 1}}},
		"the twin's input": {stakeBody([]txview.ViewCert{poolCert()}),
			map[txview.ViewInput]ResolvedInput{in(1, 0): {Address: twinAddr, Script: true, Lovelace: 10_000_000}}},
		"no input of the wallet": {stakeBody([]txview.ViewCert{poolCert()}),
			map[txview.ViewInput]ResolvedInput{in(1, 0): {Own: true, Address: mine, Lovelace: 10_000_000}}},
	}
	for name, c := range refused {
		fl, err := BuildFlow(c.v, memberFacts(true, c.inputs))
		if err != nil {
			t.Fatal(err)
		}
		if len(fl.ScriptParts) == 0 {
			t.Errorf("%s: not refused (%+v)", name, fl.Shared)
		}
	}
	// A key that is no member: the wallet's parts are a script's.
	f := memberFacts(true, resolvedClub())
	f.Key = [28]byte{9}
	if fl, _ := BuildFlow(stakeBody([]txview.ViewCert{poolCert()}), f); len(fl.ScriptParts) == 0 {
		t.Error("a key that is no member signs for the wallet's stake")
	}
	// A stake key, not a payment key: the same.
	f = memberFacts(true, resolvedClub())
	f.Role = custody.RoleStake
	if fl, _ := BuildFlow(stakeBody([]txview.ViewCert{poolCert()}), f); len(fl.ScriptParts) == 0 {
		t.Error("a stake key signs for the wallet's stake")
	}
	// Not resolved: kept, unchecked, not refused for the wallet's own stake parts; and
	// refused for another script's.
	un := memberFacts(false, nil)
	fl, err := BuildFlow(stakeBody([]txview.ViewCert{poolCert()}, rewards(7)), un)
	if err != nil {
		t.Fatal(err)
	}
	if len(fl.ScriptParts) != 0 || fl.Checked {
		t.Fatalf("an unresolved stake action of the wallet: checked %v, script parts %v", fl.Checked, fl.ScriptParts)
	}
	other := poolCert()
	other.Credential = "script:" + hex.EncodeToString([]byte{0xee, 27: 0})
	if fl, _ := BuildFlow(stakeBody([]txview.ViewCert{other}), un); len(fl.ScriptParts) == 0 {
		t.Error("an unresolved delegation of another script is not refused")
	}
}

func with3(v txview.TxView, extra txview.ViewInput) txview.TxView {
	v.Inputs = append(slices.Clone(v.Inputs), extra)
	return v
}

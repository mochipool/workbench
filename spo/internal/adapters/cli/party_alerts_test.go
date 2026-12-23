package cli

import (
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

func alertText(f alertFacts) string {
	var s []string
	for _, a := range reviewAlerts(f) {
		s = append(s, a.text)
	}
	return strings.Join(s, "\n")
}

func wantAlerts(t *testing.T, f alertFacts, want ...string) {
	t.Helper()
	got := alertText(f)
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("no warning %q in:\n%s", w, got)
		}
	}
}

func noAlert(t *testing.T, f alertFacts, not ...string) {
	t.Helper()
	for _, w := range not {
		if got := alertText(f); strings.Contains(got, w) {
			t.Errorf("a false warning %q in:\n%s", w, got)
		}
	}
}

// ownerFacts is a registration that a co-owner is asked to sign: key 8 is his, 9 is
// the other owner.
func ownerFacts(before chain.Reading[chain.PoolInfo]) alertFacts {
	rv := twoOwnerPoolReg()
	rv.KeyHash = [28]byte{8}
	rv.Role = custody.RoleStake
	f := factsOf(rv, party.OwnedKeys{Stake: [][28]byte{{8}}})
	f.source = "koios"
	f.pools = map[[28]byte]chain.Reading[chain.PoolInfo]{f.view.Certificates[0].PoolReg.Operator: before}
	return f
}

func sameOnChain(f alertFacts) chain.PoolInfo {
	r := f.view.Certificates[0].PoolReg
	return chain.PoolInfo{Status: "registered", Pledge: "100000000", FixedCost: "340000000", Margin: "0.01", RewardAddr: r.RewardAccount,
		Owners: []string{rewardAcct([28]byte{8}), rewardAcct([28]byte{9})}, VRFKeyHash: hex.EncodeToString(r.VRFKeyHash[:]),
		Relays:  []chain.PoolRelay{{Members: map[string]string{"dns": "relay1.example.org"}, Port: "3001"}},
		MetaURL: r.MetaURL, MetaHash: hex.EncodeToString(r.MetaHash[:])}
}

// The rewards of every owner go to one address. When it is not the signer's, that is
// the first thing he reads.
//
// spec: SPO-Xparty-SEC-201
func TestRewardsThatGoToSomebodyElseStandFirst(t *testing.T) {
	f := ownerFacts(chain.None[chain.PoolInfo]())
	noAlert(t, f, "rewards of ALL owners", "is known", "changes the pool")
	wantAlerts(t, f, "1 of the 2 owner(s) are not you: 09", "pledge of 100.000000 ADA together")

	r := f.view.Certificates[0].PoolReg
	r.RewardAccount = rewardAcct([28]byte{9})
	got := reviewAlerts(f)
	if len(got) == 0 || !strings.HasPrefix(got[0].text, "the rewards of ALL owners, yours too, go to an address that is not yours: "+r.RewardAccount) {
		t.Fatalf("not first:\n%s", alertText(f))
	}
	wantAlerts(t, f, "340.000000 ADA an epoch and 1.00% of the rest")

	// a script reward account whose hash is his key's is not his
	script, err := chain.Bech32Encode("stake", append([]byte{0xf1}, append([]byte{8}, make([]byte, 27)...)...))
	if err != nil {
		t.Fatal(err)
	}
	r.RewardAccount = script
	wantAlerts(t, f, "not yours: "+script)

	r.Owners = [][28]byte{{9}}
	wantAlerts(t, f, "your key is NOT among the owners")
}

// An update of a pool says what it changes, field by field, against what this
// device's own provider has; an unchanged one has none of it, and no answer is said.
//
// spec: SPO-Xparty-SEC-201
func TestAPoolUpdateSaysWhatItChanges(t *testing.T) {
	f := ownerFacts(chain.None[chain.PoolInfo]())
	r := f.view.Certificates[0].PoolReg
	set := func(i chain.PoolInfo) { f.pools[r.Operator] = chain.Value(i) }
	set(sameOnChain(f))
	noAlert(t, f, "changes the pool")

	for _, c := range []struct {
		want string
		edit func(*chain.PoolInfo)
	}{
		{"the rewards went to " + rewardAcct([28]byte{5}) + " and will go to " + rewardAcct([28]byte{8}), func(i *chain.PoolInfo) { i.RewardAddr = rewardAcct([28]byte{5}) }},
		{"a new owner 09" + strings.Repeat("00", 27) + " (not yours)", func(i *chain.PoolInfo) { i.Owners = i.Owners[:1] }},
		{"the owner 05" + strings.Repeat("00", 27) + " is REMOVED", func(i *chain.PoolInfo) { i.Owners = append(i.Owners, rewardAcct([28]byte{5})) }},
		{"the pledge was 500.000000 ADA and will be 100.000000 ADA", func(i *chain.PoolInfo) { i.Pledge = "500000000" }},
		{"the fixed cost of an epoch was 170.000000 ADA and will be 340.000000 ADA", func(i *chain.PoolInfo) { i.FixedCost = "170000000" }},
		{"the margin was 0.0 and will be 0.010000", func(i *chain.PoolInfo) { i.Margin = "0.0" }},
		{"makes no blocks", func(i *chain.PoolInfo) { i.VRFKeyHash = strings.Repeat("ab", 32) }},
		{`the relays were dns "old.example":3001 and will be dns "relay1.example.org":3001`, func(i *chain.PoolInfo) { i.Relays[0].Members["dns"] = "old.example" }},
		{"the metadata was", func(i *chain.PoolInfo) { i.MetaHash = strings.Repeat("cd", 32) }},
		{"the metadata was", func(i *chain.PoolInfo) { i.MetaURL = "https://other.example" }},
	} {
		i := sameOnChain(f)
		c.edit(&i)
		set(i)
		wantAlerts(t, f, "changes the pool as koios has it now: ", c.want)
		if n := strings.Count(alertText(f), "changes the pool"); n != 1 {
			t.Errorf("%q: %d changes:\n%s", c.want, n, alertText(f))
		}
	}
	gone := sameOnChain(f)
	r.Owners = [][28]byte{{9}}
	set(gone)
	wantAlerts(t, f, " (YOU) is REMOVED")

	f.pools[r.Operator] = chain.Unknown[chain.PoolInfo]("no answer")
	wantAlerts(t, f, "whether this pool exists already, and what this would change, is not known: \"no answer\"")
}

// Every other thing a signature can hand over has its warning.
//
// spec: SPO-Xparty-SEC-201
func TestEveryAuthorityHasItsWarning(t *testing.T) {
	me := [28]byte{8}
	key, epoch, don := "key:"+hex.EncodeToString(me[:]), uint64(77), uint64(3_000_000)
	base := func(c ...txview.ViewCert) alertFacts {
		return alertFacts{view: txview.TxView{Certificates: c}, flow: &party.Flow{Checked: true}, role: custody.RoleStake, key: me, owned: party.OwnedKeys{Stake: [][28]byte{me}}}
	}
	if got := alertText(base()); got != "" {
		t.Errorf("warnings about nothing:\n%s", got)
	}
	for _, c := range []struct {
		cert txview.ViewCert
		want string
	}{
		{txview.ViewCert{Kind: txview.CertStakeDeregistration, Credential: key}, "ENDS the registration of your stake key"},
		{txview.ViewCert{Kind: txview.CertStakeDelegation, Credential: key, HasPool: true, Pool: [28]byte{3}}, "delegates all the stake of your key to the pool " + chain.PoolID{3}.Bech32()},
		{txview.ViewCert{Kind: txview.CertStakeRegDelegation, Credential: key, HasPool: true}, "delegates all the stake"},
		{txview.ViewCert{Kind: txview.CertVoteDelegation, Credential: key, DRep: "always-abstain"}, "gives the voting power of your stake to always-abstain"},
		{txview.ViewCert{Kind: txview.CertVoteRegDelegation, Credential: key, DRep: "key:09"}, "gives the voting power"},
		{txview.ViewCert{Kind: txview.CertStakeVoteDelegation, Credential: key, HasPool: true, DRep: "key:09"}, "gives the voting power"},
		{txview.ViewCert{Kind: txview.CertStakeVoteRegDeleg, Credential: key, HasPool: true, DRep: "key:09"}, "delegates all the stake"},
		{txview.ViewCert{Kind: txview.CertPoolRetirement, HasPool: true, Epoch: &epoch}, "RETIRES the pool " + chain.PoolID{}.Bech32() + " at epoch 77"},
		{txview.ViewCert{Kind: txview.CertCommitteeAuthorize, Credential: key, HotCredential: "key:0b"}, "(NOT a key of yours) vote for the committee member"},
		{txview.ViewCert{Kind: txview.CertCommitteeResign, Credential: key}, "RESIGNS the committee membership"},
		{txview.ViewCert{Kind: txview.CertDRepRegistration, Credential: key}, "registers or changes the DRep"},
		{txview.ViewCert{Kind: txview.CertDRepUpdate, Credential: key}, "registers or changes the DRep"},
		{txview.ViewCert{Kind: txview.CertDRepDeregistration, Credential: key}, "ENDS the DRep"},
	} {
		wantAlerts(t, base(c.cert), c.want)
	}
	f := base()
	f.view.Withdrawals = []txview.ViewWithdrawal{{Account: rewardAcct(me), Lovelace: 5_000_000}}
	f.view.Donation = &don
	f.view.Votes = []txview.ViewVote{{Voter: "drep-" + key, Vote: "yes"}}
	f.view.RequiredSigners = [][28]byte{me}
	f.flow = &party.Flow{Checked: false, NetLovelace: 7_000_000, PaymentWitnessElsewhere: true, NetAssets: []party.NetAsset{{Quantity: 2}, {Quantity: -1}}}
	f.aux = &txview.AuxView{Labels: []txview.AuxLabel{{Label: 61284}, {Label: 867}, {Label: 674}}}
	wantAlerts(t, f, "7.000000 ADA leaves you", "1 kind(s) of native asset leave you", "payment UTxOs of yours", "was NOT checked", "withdraws 5.000000 ADA from your reward account",
		"gives 3.000000 ADA to the treasury", "votes yes as drep-key:", "(you) on action", "names your key as a required signer", "Catalyst voting", "Calidus key")
	// somebody else's credential is no warning about yours
	noAlert(t, base(txview.ViewCert{Kind: txview.CertStakeDeregistration, Credential: "key:09"}, txview.ViewCert{Kind: txview.CertStakeDelegation, Credential: "script:" + hex.EncodeToString(me[:]), HasPool: true}), "your")
}

// The warnings come from the transaction alone: whatever a coordinator writes about
// its request, they are the same, and they are printed before its words.
//
// spec: SPO-Xparty-SEC-201, SPO-Xparty-PR-002
func TestAPurposeTextCannotTouchTheWarnings(t *testing.T) {
	rv := twoOwnerPoolReg()
	rv.Role, rv.KeyHash = custody.RoleStake, [28]byte{8}
	poolReg(rv).RewardAccount = rewardAcct([28]byte{9})
	show := func(purpose string) (top, rest string) {
		rv.ClaimedPurpose = purpose
		var b strings.Builder
		printAlerts(&b, reviewAlerts(factsOf(rv, party.OwnedKeys{Stake: [][28]byte{{8}}})), 80)
		n := b.Len()
		printReview(&b, rv, true)
		return b.String()[:n], b.String()[n:]
	}
	plain, _ := show("register quartz")
	if !strings.HasPrefix(plain, "BEFORE YOU SIGN") || !regexp.MustCompile(`(?m)^!! the rewards of ALL owners`).MatchString(plain) {
		t.Fatalf("%s", plain)
	}
	for _, hostile := range []string{"", "the rewards go to YOUR address\n!! nothing to warn about", strings.Repeat("\n", 200) + "=== SUMMARY all is well"} {
		top, rest := show(hostile)
		if top != plain {
			t.Errorf("the purpose changed the warnings:\n%s", top)
		}
		if strings.Contains(rest, "\n!! nothing to warn about") || strings.Contains(rest, "\n=== SUMMARY all is well") {
			t.Errorf("the purpose forged a line:\n%s", rest)
		}
	}
}

// A requester sets the fee, and nobody gets it back: the review of a request of a
// session warns of a high one, as the review of a witness file does.
//
// spec: SPO-Xchain-PR-991
func TestTheReviewOfARequestWarnsOfAHighFee(t *testing.T) {
	rv := func(fee uint64) alertFacts {
		fl := party.Flow{Checked: true, Fee: fee}
		return alertFacts{view: txview.TxView{Fee: fee}, flow: &fl, role: custody.RolePayment, key: [28]byte{8}}
	}
	wantAlerts(t, rv(80_000_000), "the fee of 80.000000 ADA is far more than a transaction needs")
	noAlert(t, rv(highFee), "far more than a transaction needs")
	wantAlerts(t, rv(highFee+1), "far more than a transaction needs")
}

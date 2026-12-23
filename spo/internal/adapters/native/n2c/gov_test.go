package n2c

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	lsq "github.com/blinklabs-io/gouroboros/protocol/localstatequery"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// The files testdata/node-11.0.1-*.hex are what a real cardano-node 11.0.1
// answered on a private Conway network (tools/devnet.sh). The replies written by
// hand here vary them: the committee, constitution and ratify-state replies are in
// the one-element array of an era's results, as the node sends them.

func captured(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/node-11.0.1-" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// spec: SPO-Xchain-INV-747
func TestTheGovernanceRepliesOfARealNode(t *testing.T) {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("constitution", captured(t, "constitution"))
	n.setRaw("committee-members", captured(t, "committee"))
	n.setRaw("ratify-state", captured(t, "ratify-state"))
	c := n.dial(t)
	ctx := context.Background()
	for range 2 { // the second of each on a connection that knows the era
		r, err := c.Constitution(ctx)
		if con, ok := r.Get(); err != nil || !ok || con.Anchor.URL != "ipfs://devnet" || con.Script == nil || con.Script[0] != 0x18 {
			t.Fatalf("constitution %+v %v", r, err)
		}
		cr, err := c.CommitteeComposition(ctx)
		if cc, ok := cr.Get(); err != nil || !ok || !cc.Exists || cc.NoConfidence || cc.Threshold != (chain.Rational{Num: 0, Den: 1}) || len(cc.ActiveHot) != 0 {
			t.Fatalf("committee %+v %v", cr, err)
		}
		for _, p := range []governance.Purpose{governance.PurposePParamUpdate, governance.PurposeHardFork, governance.PurposeCommittee, governance.PurposeConstitution} {
			if r, err := c.LastEnacted(ctx, p); err != nil || !r.IsNone() {
				t.Fatalf("last enacted %v: %+v %v", p, r, err)
			}
		}
	}
	cold := governance.Credential{Hash: [28]byte(unhex(t, "df2510e0b4ad2dd14bd753589b96a81b4239cfef46404be4094cb078"))}
	r, err := c.CommitteeMember(ctx, cold)
	m, ok := r.Get()
	if err != nil || !ok || m.Cold != cold || m.Auth != governance.HotNotAuthorized || m.Status != "Active" || m.NextChange != "NoChange" || !m.Expiry.IsUnknown() {
		t.Fatalf("member %+v %v", r, err)
	}
	// A reply about someone else is not an answer.
	if r, err := c.CommitteeMember(ctx, governance.Credential{Hash: [28]byte(fill(1, 28))}); err != nil || !r.IsUnknown() {
		t.Fatalf("another member %+v %v", r, err)
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func committeeReply(statusHex string, threshold string) string {
	return "81" + "83" + "a1" + scred(0xc0) + statusHex + threshold + "182d"
}

const (
	thresholdTwoThirds = "81" + "d81e" + "82" + "02" + "03"
	thresholdNull      = "80"
)

func memberAuthorised() string {
	return "84" + "82" + "00" + "82" + "00" + "581c" + hx(0xb0, 28) + "00" + "81" + "1864" + "81" + "02"
}

func TestCommitteeMember(t *testing.T) {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("committee-members", committeeReply(memberAuthorised(), thresholdTwoThirds))
	c := n.dial(t)
	cold := governance.Credential{Hash: [28]byte(fill(0xc0, 28))}
	r, err := c.CommitteeMember(context.Background(), cold)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := r.Get()
	if !ok || m.Cold != cold || m.Auth != governance.HotAuthorized || m.Hot.Hash != [28]byte(fill(0xb0, 28)) || m.Status != "Active" || m.NextChange != "NoChange" {
		t.Fatalf("%+v", r)
	}
	if e, _ := m.Expiry.Get(); e != 100 {
		t.Errorf("expiry %v", m.Expiry)
	}
	if r, err := c.CommitteeMemberByHot(context.Background(), m.Hot); err != nil || r.IsNone() || r.IsUnknown() {
		t.Fatalf("by hot %+v %v", r, err)
	}
}

// ledgerGoldenMembers is the second result of cardano-ledger's golden file
// libs/cardano-ledger-api/golden/conway/cbor/queryCommitteeMembersState.cbor:
// five members with every hot credential status.
const ledgerGoldenMembers = "83a58201581cb16b56f5ec064be6ac3cab6035efae86b366cc3dc4a0d571603d" +
	"70e584820281827368747470733a2f2f6578616d706c652e636f6d582003170a" +
	"2e7597b7b7e3d84c05391d139a62b157e78786d8c082f29dcf4c111314028081" +
	"008200581c58e1b65718531b42494610c506cef10ff031fa817a8ff75c0ab180" +
	"e78482008201581c4bb4efce5b9566c44aafce0437573d28d6b226cbb15cf8ff" +
	"3601293c008118fa81038200581c65fc709a5e019b8aba76f6977c1c8770e4b3" +
	"6fa76f434efc588747b784820280008119012c820419015e8200581ca646474b" +
	"8f5431261506b6c273d307c7569a4eb6c96b42dd4a29520a8481010181186481" +
	"018200581ce0a714319812c3f773ba04ec5d6b3ffcd5aad85006805b047b0825" +
	"418482008200581c92bf8969a49623af689a49861adf7639b25fd663c95733f1" +
	"47f44e71008118c8810281d81e8202031896"

func TestCommitteeStateReadsTheLedgersGoldenReply(t *testing.T) {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("committee-members", "81"+ledgerGoldenMembers)
	r, err := n.dial(t).CommitteeComposition(context.Background())
	cc, ok := r.Get()
	if err != nil || !ok || !cc.Exists || cc.Threshold != (chain.Rational{Num: 2, Den: 3}) {
		t.Fatalf("%+v %v", r, err)
	}
	if len(cc.ActiveHot) == 0 {
		t.Errorf("no active hot credential: %+v", cc)
	}
}

func TestCommitteeMemberResignedNotAuthorisedAndAbsent(t *testing.T) {
	cold := governance.Credential{Hash: [28]byte(fill(0xc0, 28))}
	for name, tc := range map[string]struct {
		status string
		want   governance.HotAuth
	}{
		"resigned":       {"84" + "82" + "02" + "80" + "00" + "81" + "1864" + "81" + "02", governance.HotResigned},
		"not authorised": {"84" + "81" + "01" + "00" + "81" + "1864" + "82" + "04" + "1865", governance.HotNotAuthorized},
	} {
		n := startFakeNode(t)
		n.set("current-era", 6)
		n.setRaw("committee-members", committeeReply(tc.status, thresholdTwoThirds))
		r, err := n.dial(t).CommitteeMember(context.Background(), cold)
		if m, ok := r.Get(); err != nil || !ok || m.Auth != tc.want {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("committee-members", "81"+"83"+"a0"+thresholdTwoThirds+"182d")
	if r, err := n.dial(t).CommitteeMember(context.Background(), cold); err != nil || !r.IsNone() {
		t.Fatalf("absent member: %+v %v", r, err)
	}
	n2 := startFakeNode(t)
	n2.set("current-era", 6)
	n2.fail("committee-members", errors.New("x"))
	if r, err := n2.dial(t).CommitteeMember(context.Background(), cold); err != nil || !r.IsUnknown() {
		t.Fatalf("failed query: %+v %v", r, err)
	}
}

func TestCommitteeComposition(t *testing.T) {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("committee-members", committeeReply(memberAuthorised(), thresholdTwoThirds))
	r, err := n.dial(t).CommitteeComposition(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cc, ok := r.Get()
	hot := governance.Credential{Hash: [28]byte(fill(0xb0, 28))}
	if !ok || !cc.Exists || cc.NoConfidence || cc.Threshold != (chain.Rational{Num: 2, Den: 3}) || !cc.ActiveHot[hot] || len(cc.ActiveHot) != 1 {
		t.Fatalf("%+v", r)
	}
	n2 := startFakeNode(t)
	n2.set("current-era", 6)
	n2.setRaw("committee-members", "81"+"83"+"a0"+thresholdNull+"182d")
	r, err = n2.dial(t).CommitteeComposition(context.Background())
	if cc, ok := r.Get(); err != nil || !ok || !cc.NoConfidence || cc.Exists {
		t.Fatalf("no committee: %+v %v", r, err)
	}
}

func TestConstitution(t *testing.T) {
	anchor := "82" + "6c" + "68747470733a2f2f782e696f" + "5820" + hx(0x66, 32)
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("constitution", "81"+"82"+anchor+"581c"+hx(0x99, 28))
	r, err := n.dial(t).Constitution(context.Background())
	c, ok := r.Get()
	if err != nil || !ok || c.Anchor.URL != "https://x.io" || c.Anchor.Hash != [32]byte(fill(0x66, 32)) || c.Script == nil || c.Script[0] != 0x99 {
		t.Fatalf("%+v %v", r, err)
	}
	n2 := startFakeNode(t)
	n2.set("current-era", 6)
	n2.setRaw("constitution", "81"+"82"+anchor+"f6")
	r, _ = n2.dial(t).Constitution(context.Background())
	if c, ok := r.Get(); !ok || c.Script != nil {
		t.Fatalf("a constitution without guardrails has no script: %+v", r)
	}
	n3 := startFakeNode(t)
	n3.set("current-era", 6)
	n3.setRaw("constitution", "81"+"82"+anchor+"581b"+hx(0x99, 27))
	r, _ = n3.dial(t).Constitution(context.Background())
	if !r.IsUnknown() {
		t.Fatalf("a script hash of 27 bytes must be refused: %+v", r)
	}
}

// The two replies of a real node at one moment: the live state has the action of
// this epoch, the list of GetProposals (the snapshot of the epoch's start) does
// not. An action that was submitted a minute ago is there to be voted on.
// spec: SPO-Xchain-INV-746
func TestAnActionOfThisEpochIsListed(t *testing.T) {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("gov-state", captured(t, "gov-state"))
	n.setRaw("proposals", captured(t, "proposals"))
	c := n.dial(t)
	ctx := context.Background()
	r, err := c.GovActions(ctx, nil)
	as, ok := r.Get()
	if err != nil || !ok || len(as) != 2 || r.Limits() != "" {
		t.Fatalf("%+v %v", r, err)
	}
	fresh := as[0]
	if as[1].ProposedIn > fresh.ProposedIn {
		fresh = as[1]
	}
	r, err = c.GovActions(ctx, &fresh.ID)
	if one, ok := r.Get(); err != nil || !ok || len(one) != 1 || one[0].ID != fresh.ID || one[0].Kind != governance.InfoAction {
		t.Fatalf("%+v %v", r, err)
	}

	// A node whose live state cannot be read still lists what it can, and an
	// action that is not in that list is unknown, not absent.
	n.setRaw("gov-state", "8100")
	r, err = c.GovActions(ctx, nil)
	if as, ok := r.Get(); err != nil || !ok || len(as) != 1 || as[0].ID == fresh.ID || !strings.Contains(r.Limits(), "start of the epoch") {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err = c.GovActions(ctx, &fresh.ID); err != nil || !r.IsUnknown() || !strings.Contains(r.Why(), "start of the epoch") {
		t.Fatalf("%+v %v", r, err)
	}
}

func paramChangeAction(updates string) string {
	return "84" + "00" + "f6" + updates + "f6"
}

func TestGovActions(t *testing.T) {
	info := govActionState(0x55, 0x09, "81"+"06")
	// Keys 3 (maxTxSize) and 0 (txFeePerByte) are security-group parameters.
	secure := govActionState(0x44, 0x09, paramChangeAction("a2"+"00"+"182c"+"03"+"194000"))
	// Key 31 (dRepDeposit) is not.
	plain := govActionState(0x66, 0x09, paramChangeAction("a1"+"18"+"1f"+"1a1dcd6500"))
	unknownKey := govActionState(0x77, 0x09, paramChangeAction("a1"+"18"+"63"+"01"))
	treasury := govActionState(0x88, 0x09, "83"+"02"+"a0"+"f6")
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("proposals", "81"+"85"+info+secure+plain+unknownKey+treasury)
	c := n.dial(t)
	r, err := c.GovActions(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	as, ok := r.Get()
	if !ok || len(as) != 5 {
		t.Fatalf("%+v %v", r, err)
	}
	by := map[byte]governance.ActionState{}
	for _, a := range as {
		by[a.ID.TxID[0]] = a
	}
	if a := by[0x55]; a.Kind != governance.InfoAction || a.ID.Index != 2 || a.ProposedIn != 200 || a.ExpiresAfter != 210 ||
		a.Deposit != 100_000_000_000 || a.DepositReturn.Hash[0] != 0x09 || a.Anchor.URL != "https://x.io" || a.Anchor.Hash[0] != 0x66 {
		t.Errorf("info action %+v", a)
	}
	if a := by[0x55]; a.Votes[governance.Voter{Role: governance.RoleDRep, Cred: governance.Credential{Hash: [28]byte(fill(0xd1, 28))}}] != governance.Yes ||
		a.Votes[governance.Voter{Role: governance.RolePool, Cred: governance.Credential{Hash: [28]byte(fill(0xa1, 28))}}] != governance.No || len(a.Votes) != 2 {
		t.Errorf("votes %+v", by[0x55].Votes)
	}
	if a := by[0x44]; a.Kind != governance.ParameterChange || len(a.ParamNames) != 2 || a.ParamNames[0] != "maxTxSize" || a.ParamNames[1] != "txFeePerByte" {
		t.Errorf("secure change %+v", a)
	}
	if sec, _ := by[0x44].Security.Get(); !sec {
		t.Errorf("security group %+v", by[0x44].Security)
	}
	if sec, ok := by[0x66].Security.Get(); !ok || sec || by[0x66].ParamNames[0] != "dRepDeposit" {
		t.Errorf("plain change %+v", by[0x66])
	}
	if !by[0x77].Security.IsUnknown() {
		t.Errorf("a parameter without a name must leave the security group unknown: %+v", by[0x77].Security)
	}
	if by[0x88].Kind != governance.TreasuryWithdrawals {
		t.Errorf("treasury %+v", by[0x88])
	}
	// Filter by id.
	id := by[0x66].ID
	r, _ = c.GovActions(context.Background(), &id)
	if as, _ := r.Get(); len(as) != 1 || as[0].ID != id {
		t.Fatalf("filtered %+v", as)
	}
	// Sorted by id.
	for i := 1; i < len(as); i++ {
		if as[i-1].ID.TxID[0] > as[i].ID.TxID[0] {
			t.Fatalf("order %+v", as)
		}
	}
}

func TestGovActionsMalformedProposalIsUnknown(t *testing.T) {
	bad := govActionState(0x55, 0x09, "81"+"09") // action type 9 does not exist
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("proposals", "81"+"81"+bad)
	r, err := n.dial(t).GovActions(context.Background(), nil)
	if err != nil || !r.IsUnknown() {
		t.Fatalf("%+v %v", r, err)
	}
}

func ratifyReply(prev string) string {
	anchor := "82" + "6c" + "68747470733a2f2f782e696f" + "5820" + hx(0x66, 32)
	enact := "87" + "f6" + "82" + anchor + "f6" + "a0" + "a0" + "00" + "a0" + prev
	return "81" + "84" + enact + "80" + "80" + "f4"
}

func TestLastEnacted(t *testing.T) {
	id := func(b byte, ix string) string { return "81" + "82" + "5820" + hx(b, 32) + ix }
	// Parameter update, hard fork, committee, constitution.
	prev := "84" + "80" + id(0xaa, "03") + "80" + id(0xcc, "00")
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("ratify-state", ratifyReply(prev))
	c := n.dial(t)
	if r, err := c.LastEnacted(context.Background(), governance.PurposeHardFork); err != nil {
		t.Fatal(err)
	} else if v, ok := r.Get(); !ok || v.TxID[0] != 0xaa || v.Index != 3 {
		t.Fatalf("hard fork %+v", r)
	}
	if r, _ := c.LastEnacted(context.Background(), governance.PurposeConstitution); func() bool { v, ok := r.Get(); return !ok || v.TxID[0] != 0xcc }() {
		t.Fatalf("constitution %+v", r)
	}
	if r, err := c.LastEnacted(context.Background(), governance.PurposePParamUpdate); err != nil || !r.IsNone() {
		t.Fatalf("parameter update %+v %v", r, err)
	}
	if _, err := c.LastEnacted(context.Background(), "nonsense"); err == nil {
		t.Fatal("unknown purpose accepted")
	}
	// A shape this adapter does not know is unknown, never none.
	n2 := startFakeNode(t)
	n2.set("current-era", 6)
	n2.setRaw("ratify-state", ratifyReply("a0"))
	if r, err := n2.dial(t).LastEnacted(context.Background(), governance.PurposeHardFork); err != nil || !r.IsUnknown() {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestDRepDistribution(t *testing.T) {
	dist := "81" + "a3" + "82" + "00" + "581c" + capturedDRep + "1a000f4240" + "81" + "02" + "07" + "81" + "03" + "09"
	for epoch, wantActive := range map[int]bool{20: true, 22: true, 23: false} {
		n := startFakeNode(t)
		n.set("current-era", 6)
		n.set("epoch-no", epoch)
		n.setRaw("drep-state", "81"+capturedDRepSt)
		n.setRaw("drep-stake-distr", dist)
		r, err := n.dial(t).DRepDistribution(context.Background())
		d, ok := r.Get()
		if err != nil || !ok {
			t.Fatalf("%+v %v", r, err)
		}
		cred := governance.Credential{Hash: [28]byte(mustHex(t, capturedDRep))}
		if _, active := d.Active[cred]; active != wantActive {
			t.Errorf("epoch %d: active %v, want %v (%+v)", epoch, active, wantActive, d.Active)
		}
		if wantActive && d.Active[cred] != 1_000_000 {
			t.Errorf("stake %d", d.Active[cred])
		}
		if d.AlwaysNoConfidence != 9 {
			t.Errorf("no confidence %d", d.AlwaysNoConfidence)
		}
	}
}

func TestPoolDistribution(t *testing.T) {
	n := startFakeNode(t)
	n.set("current-era", 6)
	n.setRaw("spo-stake-distr", "81"+"a2"+"581c"+hx(0x01, 28)+"1a000f4240"+"581c"+hx(0x02, 28)+"1a001e8480")
	n.setFn("pool-default-vote", func(q any) any {
		if p := q.(*lsq.ShelleyStakePoolDefaultVoteQuery).PoolId; p[0] == 0x02 {
			return "8101" // abstain
		}
		return "8100" // no
	})
	r, err := n.dial(t).PoolDistribution(context.Background())
	ps, ok := r.Get()
	if err != nil || !ok || len(ps) != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if ps[0].Pool[0] != 1 || ps[0].Stake != 1_000_000 || ps[0].Default != "" || ps[1].Stake != 2_000_000 || ps[1].Default != governance.DefaultAlwaysAbstain {
		t.Fatalf("%+v", ps)
	}
}

// Whatever is not the shape a node sends is unknown, never "none" and never a
// panic.
// spec: SPO-Xchain-INV-747
func TestGovernanceRepliesOfAnotherShapeAreUnknown(t *testing.T) {
	anchor := "82" + "6c" + "68747470733a2f2f782e696f" + "5820" + hx(0x66, 32)
	member := func(s string) string { return "81" + "83" + "a1" + scred(0xc0) + s + thresholdTwoThirds + "182d" }
	for name, reply := range map[string]string{
		"bare":               "82" + anchor + "f6",
		"two results":        "82" + "82" + anchor + "f6" + "00",
		"not an array":       "00",
		"four of a member":   member("83" + "81" + "01" + "00" + "80"),
		"hot status 3":       member("84" + "81" + "03" + "00" + "80" + "81" + "02"),
		"member status 3":    member("84" + "81" + "01" + "03" + "80" + "81" + "02"),
		"term of two":        member("84" + "81" + "01" + "00" + "82" + "01" + "01" + "81" + "02"),
		"change 5":           member("84" + "81" + "01" + "00" + "80" + "81" + "05"),
		"change without one": member("84" + "81" + "01" + "00" + "80" + "81" + "04"),
		"negative threshold": "81" + "83" + "a0" + "81" + "d81e" + "82" + "20" + "03" + "182d",
		"short ratify state": "81" + "83" + "87" + "80" + "80" + "80" + "80" + "00" + "a0" + "80" + "80" + "80",
	} {
		t.Run(name, func(t *testing.T) {
			n := startFakeNode(t)
			n.set("current-era", 6)
			for _, q := range []string{"constitution", "committee-members", "ratify-state"} {
				n.setRaw(q, reply)
			}
			c := n.dial(t)
			ctx := context.Background()
			if r, err := c.Constitution(ctx); err != nil || !r.IsUnknown() {
				t.Errorf("constitution %+v %v", r, err)
			}
			if r, err := c.CommitteeComposition(ctx); err != nil || !r.IsUnknown() {
				t.Errorf("committee %+v %v", r, err)
			}
			if r, err := c.LastEnacted(ctx, governance.PurposeHardFork); err != nil || !r.IsUnknown() {
				t.Errorf("last enacted %+v %v", r, err)
			}
		})
	}
}

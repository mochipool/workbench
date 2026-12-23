package cli

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// sharedStakeReview is the review of a member of the shared wallet club for a body that
// does with its stake part what does says.
func sharedStakeReview(does party.SharedBody, certs []txview.ViewCert, w ...txview.ViewWithdrawal) multisig.Review {
	rv := twoOwnerPoolReg()
	rv.Role = custody.RolePayment
	rv.View.Certificates, rv.View.Withdrawals = certs, w
	rv.Flow.Shared = &party.SharedFlow{Name: "club", Address: "addr_test1club", Required: 2, Members: 3, Inputs: 1,
		InputLovelace: 100_000_000, BackLovelace: 97_800_000, NetLovelace: 2_200_000, Does: does}
	return rv
}

// The review of a stake action of a shared wallet names the action in words, worked
// out by the member's own device (the registration and its deposit, the pool, the DRep,
// the rewards and where they go, the refund), shows every certificate and withdrawal
// line whole, and approve refuses to ask on a review that folded them.
//
// spec: SPO-Xparty-PR-608, SPO-Xparty-PR-002
func TestTheReviewOfASharedStakeActionSaysWhatItDoes(t *testing.T) {
	h := [28]byte{0x52}
	cred := "script:" + hex.EncodeToString(h[:])
	pool := [28]byte{0x9a}
	dep := uint64(2_000_000)
	acct, err := chain.Bech32Encode("stake_test", append([]byte{0xf0}, h[:]...))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		rv   multisig.Review
		want []string
	}{
		"a delegation": {sharedStakeReview(party.SharedBody{Action: party.SharedDelegation, Registers: true, Deposit: dep, Pool: &pool, DRep: "always-abstain"},
			[]txview.ViewCert{{Kind: txview.CertStakeRegistration, Tag: 7, Credential: cred, Deposit: &dep},
				{Kind: txview.CertStakeDelegation, Tag: 2, Credential: cred, Pool: pool, HasPool: true},
				{Kind: txview.CertVoteDelegation, Tag: 9, Credential: cred, DRep: "always-abstain"}}),
			[]string{"what it does     a delegation of the shared wallet club", "it REGISTERS the stake address of your shared wallet club", "2.000000 ADA",
				"it DELEGATES all the stake of your shared wallet club to the pool " + chain.PoolID(pool).Bech32(),
				"it gives the voting power of your shared wallet club to always-abstain", cred}},
		"a withdrawal": {sharedStakeReview(party.SharedBody{Action: party.SharedWithdrawal, Rewards: 7_000_000, Account: acct}, nil,
			txview.ViewWithdrawal{Account: acct, Lovelace: 7_000_000}),
			[]string{"what it does     a withdrawal of the shared wallet club", "it WITHDRAWS 7.000000 ADA of rewards from " + acct, "into the wallet's own address and nowhere else"}},
		"a deregistration": {sharedStakeReview(party.SharedBody{Action: party.SharedDeregistration, Refund: dep},
			[]txview.ViewCert{{Kind: txview.CertStakeDeregistration, Tag: 8, Credential: cred, Deposit: &dep}}),
			[]string{"what it does     a deregistration of the shared wallet club", "it ENDS the stake registration of your shared wallet club",
				"The deposit of 2.000000 ADA returns to the wallet's own address", cred}},
	} {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			if n := printReview(&b, c.rv, false); n != 0 {
				t.Fatalf("%d lines folded:\n%s", n, b.String())
			}
			out := flat(b.String())
			for _, w := range c.want {
				if !strings.Contains(out, flat(w)) {
					t.Errorf("the review does not say %q:\n%s", w, b.String())
				}
			}
			alerts := flat(alertsText(reviewAlerts(factsOf(c.rv, party.OwnedKeys{}))))
			if !strings.Contains(alerts, flat(c.want[1])) {
				t.Errorf("the warnings do not say %q:\n%s", c.want[1], alerts)
			}
		})
	}
	// A certificate line folded away refuses the approval, for a shared wallet too.
	rv := sharedStakeReview(party.SharedBody{Action: party.SharedDelegation, DRep: "always-abstain"}, nil)
	for i := 0; i < 40; i++ {
		rv.View.Certificates = append(rv.View.Certificates, txview.ViewCert{Kind: txview.CertVoteDelegation, Tag: 9, Credential: cred, DRep: "always-abstain"})
	}
	var b strings.Builder
	n := printReview(&b, rv, false)
	if n == 0 {
		t.Fatalf("40 certificates were not folded:\n%s", b.String())
	}
	if err := foldedError(n, "abcd0000"); err == nil || !strings.Contains(err.Error(), "Nothing was signed") {
		t.Errorf("the refusal: %v", err)
	}
	b.Reset()
	if n := printReview(&b, rv, true); n != 0 {
		t.Errorf("--full folded %d lines", n)
	}
}

func alertsText(as []alert) string {
	var b strings.Builder
	for _, a := range as {
		b.WriteString(a.text + "\n")
	}
	return b.String()
}

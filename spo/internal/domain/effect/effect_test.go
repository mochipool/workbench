package effect

import (
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

func u(n uint64) *uint64 { return &n }

func TestAPaymentReadsAsASentence(t *testing.T) {
	v := txview.TxView{Fee: 171_000, Outputs: []txview.ViewOutput{
		{Address: "addr1bob", Lovelace: 1_234_500_000, Assets: []txview.ViewAsset{{Policy: [28]byte{1}, Name: []byte("HOSKY"), Quantity: 5000}}},
		{Address: "addr1nobody", Lovelace: 2_000_000},
		{Address: "addr1me", Lovelace: 7_000_000}}}
	b := Describe(Facts{View: v, Payer: "savings", Returns: func(o txview.ViewOutput) bool { return o.Address == "addr1me" },
		Place: func(a string) string {
			if a == "addr1bob" {
				return "$bob (ADA Handle)"
			}
			return ""
		}})
	all := b.Title + "\n" + strings.Join(b.Effects, "\n") + "\n" + b.Cost
	for _, want := range []string{"Payment\n", `Sends 1,234.5 ADA and 5,000 of the token "HOSKY" (policy 01`, "from savings to $bob (ADA Handle), address addr1bob\n",
		"Sends 2 ADA from savings to an address with no name here, address addr1nobody\n", "Returns the rest to savings: 7 ADA.", "The network fee is 0.171 ADA."} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in:\n%s", want, all)
		}
	}
}

// Every kind of certificate and every other part of a body has a sentence or is
// named as not explained.
func TestNothingIsLeftOut(t *testing.T) {
	kinds := map[string]string{
		txview.CertStakeRegistration: "Registers the stake", txview.CertStakeDeregistration: "Ends the stake registration", txview.CertStakeDelegation: "Delegates the stake",
		txview.CertPoolRegistration: "Registers", txview.CertPoolRetirement: "Closes", txview.CertVoteDelegation: "Gives the governance vote",
		txview.CertStakeVoteDelegation: "Gives the governance vote", txview.CertStakeRegDelegation: "Delegates the stake", txview.CertVoteRegDelegation: "Gives the governance vote",
		txview.CertStakeVoteRegDeleg: "Registers the stake", txview.CertCommitteeAuthorize: "Lets", txview.CertCommitteeResign: "cannot be undone",
		txview.CertDRepRegistration: "as a DRep", txview.CertDRepDeregistration: "Retires the DRep", txview.CertDRepUpdate: "public description", "new-in-a-later-era": "no plain words",
	}
	for k, want := range kinds {
		c := txview.ViewCert{Kind: k, Credential: "key:aa", Epoch: u(9), Deposit: u(2_000_000)}
		if strings.Contains(k, "delegation") {
			c.HasPool = !strings.HasPrefix(k, "vote")
			if strings.Contains(k, "vote") {
				c.DRep = "always-abstain"
			}
		}
		b := Describe(Facts{View: txview.TxView{Certificates: []txview.ViewCert{c}}})
		if !strings.Contains(strings.Join(b.Effects, "\n"), want) {
			t.Errorf("%s: %v", k, b.Effects)
		}
		if strings.Contains(b.Title, "no effect") {
			t.Errorf("%s has the title %q", k, b.Title)
		}
	}
	h := [32]byte{1}
	b := Describe(Facts{View: txview.TxView{ScriptDataHash: &h, AuxDataHash: &h, ReferenceInputs: make([]txview.ViewInput, 1), Donation: u(5_000_000),
		Mint:        []txview.ViewAsset{{Quantity: 3}, {Quantity: -4}},
		Withdrawals: []txview.ViewWithdrawal{{Account: "stake1x", Lovelace: 1_000_000}},
		Votes:       []txview.ViewVote{{Voter: "drep-key:aa", Vote: "yes"}},
		Proposals:   []txview.ViewProposal{{ActionKind: "info", Deposit: 1}},
		Outputs:     []txview.ViewOutput{{Address: "a", InlineDatum: true, ScriptRef: true}}}})
	all := strings.Join(append(b.Effects, b.Unexplained...), "\n")
	for _, want := range []string{"Creates 3", "Destroys 4", "Takes 1 ADA of staking rewards", "Votes YES", "Proposes", "Gives 5 ADA to the Cardano treasury", "runs a script", "metadata", "other transactions", "carries data", "carries a script"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in:\n%s", want, all)
		}
	}
}

func TestSignatures(t *testing.T) {
	s := Signatures{Lines: []Signature{{Who: "alice", As: "stake key", Signed: true}, {Who: "bob", As: "stake key", Note: "asked for it"}, {Who: "carol", As: "stake key"}}}
	if s.Head() != "Signatures: 1 of 3" || strings.Join(s.Waiting(), " ") != "bob carol" {
		t.Errorf("%q %v", s.Head(), s.Waiting())
	}
	if got := s.Rows()[1]; got != "[ ] bob (stake key): waiting, asked for it" {
		t.Error(got)
	}
	s.Needed = 1
	if !s.Complete() || s.Waiting() != nil || s.Rows()[2] != "[ ] carol (stake key): not needed any more" {
		t.Errorf("%q %v", s.Head(), s.Rows())
	}
}

package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	dgov "github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

func testAccount(t *testing.T, head byte, h [28]byte) string {
	t.Helper()
	s, err := chain.Bech32Encode("stake_test", append([]byte{head}, h[:]...))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func squash(s string) string { return strings.ReplaceAll(s, " ", "") }

// The requester says "register my DRep", "send the rent", "mint 5"; the transaction
// does something more. For every kind of request, what was slipped in stands in the
// block above the question, in words worked out from the transaction.
//
// spec: SPO-Xparty-SEC-601, SPO-Xparty-SEC-603, SPO-Xparty-SEC-864
func TestWhatWasSlippedInStandsBeforeTheQuestion(t *testing.T) {
	me, thief := [28]byte{0xaa, 1}, [28]byte{0xee, 2}
	hx := func(h [28]byte) string { return hex.EncodeToString(h[:]) }
	sig := func(k [28]byte) nativescript.Script {
		return nativescript.Script{Kind: nativescript.Sig, Key: nativescript.KeyHash(k)}
	}
	alice := sharedwallet.Member{Name: "alice", Key: [32]byte{1}}
	coop, err := sharedwallet.New(2, []sharedwallet.Member{alice, {Name: "bob", Key: [32]byte{2}}, {Name: "carol", Key: [32]byte{3}}})
	if err != nil {
		t.Fatal(err)
	}
	coop.Staked = true
	coopAddr, err := coop.Address(0)
	if err != nil {
		t.Fatal(err)
	}
	ch := coop.ScriptHash()
	// the wallet's payment part with the thief's stake part
	franken, err := chain.Bech32Encode("addr_test", append(append([]byte{0x10}, ch[:]...), thief[:]...))
	if err != nil {
		t.Fatal(err)
	}
	mine, theirs := sig(me).Encode(), sig(thief).Encode()
	clubScript := nativescript.Script{Kind: nativescript.AtLeast, Required: 2, Subs: []nativescript.Script{sig(me), sig(thief)}}
	club := clubScript.Encode()
	clubAddr, err := sharedwallet.AddressOf(clubScript, 0)
	if err != nil {
		t.Fatal(err)
	}
	deposit, coll := uint64(500_000_000), uint64(6_000_000)
	pay := []txview.ViewOutput{{Address: string(coopAddr), Lovelace: 10_000_000}}

	for _, c := range []struct {
		name string
		role custody.Role
		key  [28]byte
		view txview.TxView
		part pool.FileParts
		want []string
	}{
		{"a second certificate beside a DRep registration", custody.RoleDRep, me, txview.TxView{Outputs: pay, Certificates: []txview.ViewCert{
			{Kind: txview.CertDRepRegistration, Credential: "key:" + hx(me), Deposit: &deposit},
			{Kind: txview.CertDRepDeregistration, Credential: "key:" + hx(me), Deposit: &deposit}}}, pool.FileParts{},
			[]string{"DREP KEY " + hx(me), "pays a deposit of 500.000000 ADA", "it ENDS the DRep key:" + hx(me), "takes back the deposit of 500.000000 ADA"}},
		{"a withdrawal to the requester", custody.RoleDRep, me, txview.TxView{Outputs: pay, Certificates: []txview.ViewCert{{Kind: txview.CertDRepUpdate, Credential: "key:" + hx(me)}},
			Withdrawals: []txview.ViewWithdrawal{{Account: testAccount(t, 0xe0, thief), Lovelace: 9_000_000}}}, pool.FileParts{},
			[]string{"it withdraws 9.000000 ADA from " + testAccount(t, 0xe0, thief) + ", no reward account of yours"}},
		{"a hot key of somebody else", custody.RoleCommitteeCold, me, txview.TxView{Outputs: pay, Certificates: []txview.ViewCert{
			{Kind: txview.CertCommitteeAuthorize, Credential: "key:" + hx(me), HotCredential: "key:" + hx(thief)}}}, pool.FileParts{},
			[]string{"COMMITTEE COLD KEY " + hx(me), "it lets key:" + hx(thief) + " (NOT a key of yours) vote"}},
		{"a second vote", custody.RoleCommitteeHot, me, txview.TxView{Outputs: pay, Votes: []txview.ViewVote{
			{Voter: "committee-key:" + hx(me), Vote: "yes"}, {Voter: "committee-key:" + hx(me), Vote: "no", ActionIx: 7}}}, pool.FileParts{},
			[]string{"COMMITTEE HOT KEY", "votes yes as", "votes no as", "#7"}},
		{"a mint under the co-signer's policy", custody.RolePayment, me, txview.TxView{Outputs: pay, Mint: []txview.ViewAsset{
			{Policy: nativescript.Hash(0, mine), Name: []byte("GOLD"), Quantity: 1000}}}, pool.FileParts{Scripts: [][]byte{mine}},
			[]string{"it MINTS 1000", "under a policy OF YOURS"}},
		{"a mint under the script of a wallet that is not recorded here", custody.RolePayment, me, txview.TxView{Outputs: pay, Mint: []txview.ViewAsset{
			{Policy: nativescript.Hash(0, club), Name: []byte("X"), Quantity: 1}}}, pool.FileParts{Scripts: [][]byte{club}},
			[]string{"is also the script of " + string(clubAddr), "your signature allows that too"}},
		{"a burn beside a mint", custody.RolePolicy, me, txview.TxView{Outputs: pay, Mint: []txview.ViewAsset{
			{Policy: nativescript.Hash(0, mine), Name: []byte("GOLD"), Quantity: 5}, {Policy: nativescript.Hash(0, theirs), Name: []byte("X"), Quantity: -9}}},
			pool.FileParts{Scripts: [][]byte{mine, theirs}},
			[]string{"POLICY KEY " + hx(me), "it MINTS 5", "it BURNS 9", "of somebody else"}},
		{"treasury money for the requester", custody.RolePayment, me, txview.TxView{Outputs: pay, TotalCollateral: &coll}, pool.FileParts{Actions: []dgov.Action{
			{Kind: dgov.TreasuryWithdrawals, Deposit: 100_000_000_000, Return: chain.StakeAddress(testAccount(t, 0xe0, thief)),
				Withdrawals: []dgov.Withdrawal{{Account: chain.StakeAddress(testAccount(t, 0xe0, thief)), Amount: 1_000_000}, {Account: chain.StakeAddress(testAccount(t, 0xf0, ch)), Amount: 2_000_000}}}}},
			[]string{"deposit of 100000.000000 ADA returns to " + testAccount(t, 0xe0, thief) + " (NO account of yours)", "takes 1.000000 ADA from the treasury to " + testAccount(t, 0xe0, thief) + " (NO account of yours)",
				"(your shared wallet coop)", "6.000000 ADA is lost"}},
		{"the wallet's address with another stake part", custody.RolePayment, alice.Hash(), txview.TxView{Outputs: []txview.ViewOutput{{Address: franken, Lovelace: 900_000_000}}},
			pool.FileParts{Scripts: [][]byte{coop.Script().Encode()}},
			[]string{"SHARED WALLET coop", "900.000000 ADA goes to " + franken, "STAKE PART IS NOT ITS OWN"}},
		{"the end of a shared delegation, and its rewards", custody.RolePayment, alice.Hash(), txview.TxView{Outputs: pay,
			Certificates: []txview.ViewCert{{Kind: txview.CertStakeDeregistration, Credential: "script:" + hx(ch), Deposit: &deposit}, {Kind: txview.CertVoteDelegation, Credential: "script:" + hx(ch), DRep: "key:" + hx(thief)}},
			Withdrawals:  []txview.ViewWithdrawal{{Account: testAccount(t, 0xf0, ch), Lovelace: 3_000_000}}},
			pool.FileParts{Scripts: [][]byte{coop.Script().Encode()}},
			[]string{"withdraws 3.000000 ADA of rewards of your shared wallet coop", "it ENDS the stake registration of script:" + hx(ch) + " (your shared wallet coop)",
				"gives the voting power of script:" + hx(ch) + " (your shared wallet coop) to key:" + hx(thief), "goes to your shared wallet coop"}},
		{"a fee that pays the requester's pool", custody.RolePayment, me, txview.TxView{Outputs: pay, Fee: 80_000_000}, pool.FileParts{}, []string{"the fee is 80.000000 ADA", "far more than a transaction needs"}},
		{"an extra script", custody.RoleDRep, me, txview.TxView{Outputs: pay, Certificates: []txview.ViewCert{{Kind: txview.CertStakeDeregistration, Credential: "script:" + hx(nativescript.Hash(0, theirs))}}},
			pool.FileParts{Scripts: [][]byte{theirs}}, []string{"is NOT a shared wallet of this workspace", "it ENDS the stake registration of script:"}},
		{"a donation", custody.RolePayment, me, txview.TxView{Outputs: pay, Donation: &deposit}, pool.FileParts{}, []string{"gives 500.000000 ADA to the treasury"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ask := reviewport.SigningAsk{Slot: "x", Role: c.role, Key: c.key, View: c.view, Parts: c.part, Scripts: c.part.Scripts}
			var out bytes.Buffer
			a := newApp(Deps{Terminal: &scriptTerm{t: t, lines: []string{"n"}}, Out: &out, Err: &out})
			if ok, err := (terminalApprover{a: a, shared: ownScripts{read: true, wallets: []ownShared{{"coop", coop}}}}).ApproveSigning(context.Background(), ask); ok || err != nil {
				t.Fatal(ok, err)
			}
			got := strings.Join(strings.Fields(out.String()), " ")
			i := strings.Index(got, "BEFORE YOU SIGN")
			if i < 0 {
				t.Fatalf("no block:\n%s", got)
			}
			for _, w := range c.want {
				if !strings.Contains(squash(got[i:]), squash(w)) { // long words are wrapped
					t.Errorf("%q is missing:\n%s", w, got[i:])
				}
			}
		})
	}
}

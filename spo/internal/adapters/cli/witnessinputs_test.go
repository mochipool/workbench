package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

type ownChain struct {
	at  map[chain.OutRef]chain.Reading[chain.ResolvedUtxo]
	err error
}

func (ownChain) Source() chain.Source { return "koios" }

func (c ownChain) ResolveUtxos(context.Context, []chain.OutRef) (map[chain.OutRef]chain.Reading[chain.ResolvedUtxo], error) {
	return c.at, c.err
}

// Bob puts the script of the wallet "rent" in a file whose inputs are elsewhere, or
// leaves it out of one that spends "rent". What is spent is what this device's own
// provider says, and where it says nothing the review says so.
//
// spec: SPO-Xparty-SEC-862
func TestAWitnessFileSaysWhoseMoneyIsSpent(t *testing.T) {
	alice := sharedwallet.Member{Name: "alice", Key: [32]byte{1}}
	rent, err := sharedwallet.New(2, []sharedwallet.Member{alice, {Name: "bob", Key: [32]byte{2}}})
	if err != nil {
		t.Fatal(err)
	}
	rentAddr, err := rent.Address(0)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := chain.Bech32Decode(string(rentAddr))
	if err != nil {
		t.Fatal(err)
	}
	addr := func(header byte, pay []byte, stake ...byte) chain.Address {
		s, err := chain.Bech32Encode("addr_test", append(append([]byte{header}, pay...), stake...))
		if err != nil {
			t.Fatal(err)
		}
		return chain.Address(s)
	}
	fill := func(b byte) []byte { return bytes.Repeat([]byte{b}, 28) }
	mine := [28]byte(fill(5))
	// the script of "rent" with a stake key of Bob's beside it is spent by the same members
	rentStaked := addr(0x10, raw[1:], fill(9)...)
	// a KEY address with the bytes of the script hash is not the wallet
	lookalike := addr(0x60, raw[1:])

	at := func(a chain.Address, n uint64) chain.Reading[chain.ResolvedUtxo] {
		return chain.Value(chain.ResolvedUtxo{Address: a, Lovelace: chain.Lovelace(n)})
	}
	staked := rent
	staked.Staked = true
	stakedAddr, err := staked.Address(0)
	if err != nil {
		t.Fatal(err)
	}
	const names, spends = "carries the script of your SHARED WALLET rent", "of your SHARED WALLET rent"
	notResolved := "was NOT resolved in full"
	for _, c := range []struct {
		name       string
		staked     bool
		in         []chain.Reading[chain.ResolvedUtxo]
		err        error
		offline    bool
		script     bool
		want, none []string
	}{
		{name: "the wallet", script: true, in: []chain.Reading[chain.ResolvedUtxo]{at(rentAddr, 4_000_000), at(rentAddr, 3_000_000)},
			want: []string{names, "it SPENDS 7.000000 ADA " + spends + ", " + string(rentAddr) + " (as koios says)"}, none: []string{notResolved, "NONE of its inputs"}},
		{name: "the wallet, its script left out", in: []chain.Reading[chain.ResolvedUtxo]{at(rentAddr, 4_000_000)}, want: []string{"it SPENDS 4.000000 ADA " + spends}},
		{name: "the wallet under a stake key", in: []chain.Reading[chain.ResolvedUtxo]{at(rentStaked, 4_000_000)}, want: []string{"it SPENDS 4.000000 ADA " + spends + ", " + string(rentStaked)}},
		{name: "a wallet with a stake part", staked: true, script: true, in: []chain.Reading[chain.ResolvedUtxo]{at(stakedAddr, 4_000_000)}, want: []string{"it SPENDS 4.000000 ADA of your SHARED WALLET pool, " + string(stakedAddr)}, none: []string{notResolved, "NONE of its inputs"}},
		{name: "the script of a wallet with a stake part, passed off", staked: true, script: true, in: []chain.Reading[chain.ResolvedUtxo]{at(addr(0x70, fill(8)), 4_000_000)}, want: []string{"NONE of its inputs is there"}, none: []string{"it SPENDS", "it spends or"}},
		{name: "a passed off script", script: true, in: []chain.Reading[chain.ResolvedUtxo]{at(addr(0x70, fill(8)), 4_000_000)},
			want: []string{names, "NONE of its inputs is there", "it spends 4.000000 ADA at"}, none: []string{"SPENDS 4"}},
		{name: "a key address with the bytes of the script", in: []chain.Reading[chain.ResolvedUtxo]{at(lookalike, 4_000_000)}, want: []string{"it spends 4.000000 ADA at"}, none: []string{"it SPENDS"}},
		{name: "a key of this workspace", in: []chain.Reading[chain.ResolvedUtxo]{at(addr(0x60, mine[:]), 4_000_000)}, want: []string{"it SPENDS 4.000000 ADA of YOUR OWN"}},
		{name: "one input unknown", script: true, in: []chain.Reading[chain.ResolvedUtxo]{at(rentAddr, 4_000_000), chain.Unknown[chain.ResolvedUtxo]("no \x1b[2J answer")},
			want: []string{"it SPENDS 4.000000 ADA " + spends, notResolved, `no \u{1b}[2J answer`}},
		{name: "one input spent, the others strange", script: true, in: []chain.Reading[chain.ResolvedUtxo]{at(addr(0x60, fill(7)), 1), chain.None[chain.ResolvedUtxo]()},
			want: []string{notResolved, "does not exist or is spent"}, none: []string{"NONE of its inputs"}},
		{name: "the provider fails", script: true, in: make([]chain.Reading[chain.ResolvedUtxo], 1), err: errors.New("down"), want: []string{notResolved, "down"}, none: []string{"NONE of its inputs", "SPENDS"}},
		{name: "offline", script: true, in: make([]chain.Reading[chain.ResolvedUtxo], 1), offline: true, want: []string{notResolved, "no chain provider of your own was asked"}, none: []string{"NONE of its inputs", "SPENDS"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			own := ownChain{at: map[chain.OutRef]chain.Reading[chain.ResolvedUtxo]{}, err: c.err}
			var v txview.TxView
			for i, r := range c.in {
				in := txview.ViewInput{TxID: [32]byte{6}, Index: uint32(i)}
				v.Inputs = append(v.Inputs, in)
				own.at[chain.OutRef{TxID: chain.TxID(in.TxID), Index: in.Index}] = r
			}
			ask := reviewport.SigningAsk{Slot: "alice", Role: custody.RolePayment, Key: alice.Hash(), View: v}
			if c.script {
				ask.Scripts = [][]byte{rent.Script().Encode()}
			}
			var b bytes.Buffer
			ap := terminalApprover{a: newApp(Deps{Terminal: &scriptTerm{t: t, lines: []string{"n"}}, Out: &b, Err: &b}),
				owned: party.OwnedKeys{Payment: [][28]byte{mine}}, shared: ownScripts{read: true, wallets: []ownShared{{"rent", rent}}}}
			if c.staked { // two wallets with one script: the address tells them apart
				ap.shared.wallets = append(ap.shared.wallets, ownShared{"pool", staked})
			}
			if !c.offline {
				ap.inputs = own
			}
			if ok, err := ap.ApproveSigning(context.Background(), ask); ok || err != nil {
				t.Fatal(ok, err)
			}
			flat := func(s string) string { return strings.Join(strings.Fields(s), "") } // an address is broken over two rows
			got := flat(b.String())
			for _, w := range c.want {
				if !strings.Contains(got, flat(w)) {
					t.Errorf("%q is missing:\n%s", w, got)
				}
			}
			for _, w := range c.none {
				if strings.Contains(got, flat(w)) {
					t.Errorf("%q is said:\n%s", w, got)
				}
			}
		})
	}
}

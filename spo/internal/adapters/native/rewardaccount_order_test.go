package native

import (
	"bytes"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// The treasury-withdrawal map is in the ledger's order of reward accounts
// (network, then script before key, then hash), which cardano-cli writes
// whatever the order of its flags (observed with the pinned cardano-cli in
// test/parity: TestGovActionFilesMatchCardanoCLI). The header byte alone would
// put key accounts first.
//
// spec: SPO-25a-EXT-009
func TestRewardAccountOrderPutsScriptAccountsBeforeKeyAccounts(t *testing.T) {
	want := [][]byte{ // in the ledger's order
		accountBytes(0xf0, 0x6b), accountBytes(0xe0, 0x01), accountBytes(0xe0, 0x5a), accountBytes(0xf1, 0x02), accountBytes(0xe1, 0x01),
	}
	a := governance.Action{Kind: governance.TreasuryWithdrawals, Deposit: 1, Anchor: governance.Anchor{URL: "https://x.org/a", Hash: [32]byte{1}}}
	for i := range want { // given in the opposite order
		hrp := "stake_test"
		b := want[len(want)-1-i]
		if b[0]&1 == 1 {
			hrp = "stake"
		}
		s, err := chain.Bech32Encode(hrp, b)
		if err != nil {
			t.Fatal(err)
		}
		a.Withdrawals = append(a.Withdrawals, governance.Withdrawal{Account: chain.StakeAddress(s), Amount: 5})
	}
	a.Return = a.Withdrawals[0].Account
	raw, err := encodeAction(a)
	if err != nil {
		t.Fatal(err)
	}
	at := 4 + 29 // past the deposit-return account
	for i, w := range want {
		n := bytes.Index(raw[at:], w)
		if n < 0 {
			t.Fatalf("account %d (%x) is not after account %d in %x", i, w, i-1, raw)
		}
		at += n
	}
}

func accountBytes(header, fill byte) []byte {
	return append([]byte{header}, bytes.Repeat([]byte{fill}, 28)...)
}

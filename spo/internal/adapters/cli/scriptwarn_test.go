package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

// Bob asks Alice to sign for their wallet "rent". The transaction moves everything to
// an address that Bob spends from alone, whose script also lists Alice's key, and the
// file carries that script in place of the one of "rent". The ledger is given the right
// script later; Alice must not be told that the money stays.
//
// spec: SPO-Xparty-SEC-303
func TestAWitnessFileCannotPassOffAnotherScript(t *testing.T) {
	member := func(n string, b byte) sharedwallet.Member { return sharedwallet.Member{Name: n, Key: [32]byte{b}} }
	alice, bob, carol := member("alice", 1), member("bob", 2), member("carol", 3)
	mk := func(m int, ms ...sharedwallet.Member) (sharedwallet.Wallet, string) {
		w, err := sharedwallet.New(m, ms)
		if err != nil {
			t.Fatal(err)
		}
		a, err := w.Address(0)
		if err != nil {
			t.Fatal(err)
		}
		return w, string(a)
	}
	rent, rentAddr := mk(2, alice, bob, carol)
	trap, trapAddr := mk(1, alice, bob)
	const outside = "addr_test1qoutside"
	token := strings.Repeat("09", 28) + ".aabb"
	tokens := "7 " + token + ", 7 " + token
	assets := func(n int) (out []txview.ViewAsset) {
		for range n {
			out = append(out, txview.ViewAsset{Policy: [28]byte(bytes.Repeat([]byte{9}, 28)), Name: []byte{0xaa, 0xbb}, Quantity: 7})
		}
		return out
	}
	sign := func(to string, n int, scripts ...sharedwallet.Wallet) string {
		v := txview.TxView{Fee: 90_000_000, Outputs: []txview.ViewOutput{
			{Address: outside, Lovelace: 5_000_000, Assets: assets(n)}, {Address: to, Lovelace: 900_000_000, Assets: assets(2)}}}
		ask := reviewport.SigningAsk{Slot: "alice", Role: custody.RolePayment, Key: alice.Hash(), View: v}
		for _, s := range scripts {
			ask.Scripts = append(ask.Scripts, s.Script().Encode())
		}
		var out bytes.Buffer
		a := newApp(Deps{Terminal: &scriptTerm{t: t, lines: []string{"n"}}, Out: &out, Err: &out})
		if ok, err := (terminalApprover{a: a, shared: ownScripts{read: true, wallets: []ownShared{{"rent", rent}}}}).ApproveSigning(context.Background(), ask); ok || err != nil {
			t.Fatal(ok, err)
		}
		return strings.Join(strings.Fields(out.String()), " ")
	}
	has := func(name, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q is missing:\n%s", name, w, got)
			}
		}
	}

	got := sign(trapAddr, 0, trap)
	has("another script", got, "it carries the script of "+trapAddr+", which is NOT a wallet of this workspace (1 of 2 keys sign; your key is a member)", "LEAVES it",
		"900.000000 ADA and 2 kinds of native asset ("+tokens+") goes out to "+trapAddr+", the script that is NOT a wallet of this workspace",
		"5.000000 ADA goes out to "+outside, "the fee is 90.000000 ADA",
		"does not carry its script")
	if strings.Contains(got, "SHARED WALLET") {
		t.Errorf("a script of somebody else is called the shared wallet:\n%s", got)
	}
	question := got[strings.LastIndex(got, "!! "):]
	has("beside the question", question, "a script that is NOT of your wallets", "pays a script that is NOT yours")

	has("both scripts", sign(trapAddr, 0, rent, trap), trapAddr+", which is NOT a wallet of this workspace", "your SHARED WALLET rent, "+rentAddr)
	has("no script", sign(trapAddr, 0), "your key is a member of your shared wallet rent, and the file does not carry its script", "goes out to "+trapAddr)

	honest := sign(rentAddr, 5, rent)
	has("the wallet's own", honest, "your SHARED WALLET rent, "+rentAddr+" (2 of 3 keys sign; your key is a member)", "900.000000 ADA and 2 kinds of native asset ("+tokens+") goes to your shared wallet rent",
		"5.000000 ADA and 5 kinds of native asset ("+tokens+", 7 "+token+", and 2 more) goes out to "+outside, "the fee is 90.000000 ADA")
	if strings.Contains(honest, "NOT a wallet") || strings.Contains(honest, "does not carry") {
		t.Errorf("an honest file is warned about:\n%s", honest)
	}
}

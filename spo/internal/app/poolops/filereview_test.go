package poolops

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

func accountOf(t *testing.T, hrp string, head, fill byte) chain.StakeAddress {
	t.Helper()
	b := []byte{head}
	for range 28 {
		b = append(b, fill)
	}
	s, err := chain.Bech32Encode(hrp, b)
	if err != nil {
		t.Fatal(err)
	}
	return chain.StakeAddress(s)
}

// What the maker of a witness file adds to the transaction is either in what the
// signer is shown, or the file is refused. Each case is a real body.
//
// spec: SPO-Xparty-PRE-601, SPO-Xparty-SEC-601
func TestAddedPartsAreShownOrRefused(t *testing.T) {
	addr, err := native.Ledger{}.BuildAddress(0, [28]byte{1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mainnet, err := native.Ledger{}.BuildAddress(1, [28]byte{1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := [28]byte{0xaa}
	policy := assets.PolicyScript(hex.EncodeToString(key[:]), 0, false)
	id := assets.PolicyOf(key, 0, false)
	account := accountOf(t, "stake_test", 0xe0, 7)
	action := func(net string, head byte) txbuild.ProposalAttachment {
		a := governance.Action{Kind: governance.TreasuryWithdrawals, Deposit: 100_000_000_000, Return: account,
			Anchor:      governance.Anchor{URL: "https://example.com/a.json"},
			Withdrawals: []governance.Withdrawal{{Account: accountOf(t, net, head, 9), Amount: 77_000_000}}}
		a.ReturnKey.Hash = [28]byte(bytes.Repeat([]byte{7}, 28))
		a.Withdrawals[0].Key.Hash = [28]byte(bytes.Repeat([]byte{9}, 28))
		f, err := native.Ledger{}.BuildActionFile(a)
		if err != nil {
			t.Fatal(err)
		}
		return txbuild.ProposalAttachment{Action: f.Action, CBOR: f.CBOR}
	}
	base := func() txbuild.BodySpec {
		return txbuild.BodySpec{Inputs: []chain.Utxo{{TxID: chain.TxID{1}, Lovelace: 100_000_000}},
			Outputs: []txbuild.Output{{Address: addr, Lovelace: 99_000_000}}, Fee: 1_000_000, TTL: 1000}
	}
	read := func(spec txbuild.BodySpec) (txview.TxView, *txview.AuxView, []governance.Action, error) {
		t.Helper()
		b, err := native.Ledger{}.BuildBody(spec)
		if err != nil {
			t.Fatal(err)
		}
		v, aux, p, err := ReadFileTx(native.TxViewer{}, b.CBOR, 0)
		return v, aux, p.Actions, err
	}

	s := base()
	s.Mint, s.MintScripts = []txbuild.MintEntry{{Asset: chain.AssetID{Policy: id, Name: []byte("AB")}, Quantity: 3}}, [][]byte{policy}
	if v, _, _, err := read(s); err != nil || len(v.Mint) != 1 || v.Mint[0].Quantity != 3 {
		t.Errorf("a mint with its script: %+v %v", v.Mint, err)
	}
	s.MintScripts = nil
	if _, _, _, err := read(s); !errors.Is(err, ErrBodyNotDisplayable) || !strings.Contains(err.Error(), "a mint") {
		t.Errorf("a mint whose script is left out: %v", err)
	}

	s = base()
	s.Proposals = []txbuild.ProposalAttachment{action("stake_test", 0xe0)}
	if _, _, as, err := read(s); err != nil || len(as) != 1 || as[0].Kind != governance.TreasuryWithdrawals || as[0].Withdrawals[0].Amount != 77_000_000 {
		t.Errorf("a treasury withdrawal: %+v %v", as, err)
	}

	s = base()
	s.Withdrawals = []txbuild.Withdrawal{{Reward: account, Credential: stake.KeyHash(bytes.Repeat([]byte{7}, 28)), Amount: 5_000_000}}
	if v, _, _, err := read(s); err != nil || len(v.Withdrawals) != 1 {
		t.Errorf("a withdrawal is not in the view: %+v %v", v.Withdrawals, err)
	}
	s = base()
	s.Message = []string{"hello"}
	if _, aux, _, err := read(s); err != nil || aux == nil {
		t.Errorf("metadata is not in the view: %v", err)
	}
	s = base()
	s.Outputs[0].Address = mainnet
	if _, _, _, err := read(s); !errors.Is(err, txview.ErrNetwork) {
		t.Errorf("an output on another network: %v", err)
	}

	// The metadata of the file is exchanged for another: the hash in the body tells.
	s = base()
	s.Message = []string{"rent"}
	b, err := native.Ledger{}.BuildBody(s)
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(b.CBOR), "rent", "loan", 1)
	if _, _, _, err := ReadFileTx(native.TxViewer{}, []byte(forged), 0); err == nil {
		t.Error("exchanged metadata is shown as if it were signed")
	}

	// The coordinator that opens a collection reads by the same rule; the one that
	// asks peers does not take a mint at all.
	s = base()
	s.Mint, s.MintScripts = []txbuild.MintEntry{{Asset: chain.AssetID{Policy: id, Name: []byte("AB")}, Quantity: 3}}, [][]byte{policy}
	b, _ = native.Ledger{}.BuildBody(s)
	cv := &CollectionViewer{TxViewer: native.TxViewer{}}
	body, err := cv.BodyOf(b.CBOR)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := cv.View(body); err != nil || len(v.Undisplayable()) != 0 {
		t.Errorf("an explained mint cannot be collected: %v %v", v.Undisplayable(), err)
	}
	if v, err := (native.TxViewer{}).View(body); err != nil || len(v.Undisplayable()) == 0 {
		t.Error("a mint would leave as a request over a session")
	}
}

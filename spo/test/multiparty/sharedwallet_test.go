package multiparty

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// The attacks on a member of a shared wallet who is asked over a session: the
// coordinator is enrolled, may ask for payment keys, and is hostile.

func walletAddr(t *testing.T, header byte, parts ...[28]byte) chain.Address {
	t.Helper()
	b := []byte{header}
	for _, p := range parts {
		b = append(b, p[:]...)
	}
	a, err := chain.Bech32Encode("addr_test", b)
	if err != nil {
		t.Fatal(err)
	}
	return chain.Address(a)
}

type sharedFixture struct {
	*fixture
	addr, addr2, strange chain.Address
	in, in2, inStrange   chain.Utxo
}

// newShared gives bob two shared wallets, 2 of 3 each, that his payment key is a
// member of, and knows of a third script that is none of his.
func newShared(t *testing.T) *sharedFixture {
	f := &sharedFixture{fixture: newFixture(t, payAndStake)}
	one, two, three := [28]byte{0x51}, [28]byte{0x52}, [28]byte{0x53}
	f.addr, f.addr2, f.strange = walletAddr(t, 0x70, one), walletAddr(t, 0x30, two, two), walletAddr(t, 0x70, three)
	members := [][28]byte{f.payHash, {1}, {2}}
	f.B.Shared = []party.SharedWallet{
		{Name: "ours", Address: string(f.addr), Script: one, Required: 2, Members: members},
		{Name: "other", Address: string(f.addr2), Script: two, Required: 2, Members: members},
	}
	for i, x := range []struct {
		at *chain.Utxo
		to chain.Address
	}{{&f.in, f.addr}, {&f.in2, f.addr2}, {&f.inStrange, f.strange}} {
		*x.at = chain.Utxo{TxID: chain.TxID{0x60, byte(i)}, Lovelace: 100_000_000}
		f.utxos.put(x.to, *x.at)
	}
	f.grant(true, one, two)
	return f
}

// grant sets what the coordinator may ask of bob.
func (f *sharedFixture) grant(unscoped bool, wallets ...[28]byte) {
	f.B.SetScope("coordinator", party.Scope{KeyRoles: []custody.Role{custody.RolePayment, custody.RoleStake}, Unscoped: unscoped, Wallets: wallets})
}

// spend is a payment out of the inputs: 30 ada to a stranger, the rest to back.
func (f *sharedFixture) spend(back chain.Address, edit func(*txbuild.BodySpec), in ...chain.Utxo) txbuild.TxBody {
	var sum chain.Lovelace
	for _, u := range in {
		sum += u.Lovelace
	}
	s := txbuild.BodySpec{Inputs: in, Fee: 200_000, Outputs: []txbuild.Output{
		{Address: f.testnetAddr(other28), Lovelace: 30_000_000}, {Address: back, Lovelace: sum - 30_200_000}}}
	if edit != nil {
		edit(&s)
	}
	return f.builtBody(s)
}

func (f *sharedFixture) ask(body txbuild.TxBody) (multisig.Handled, []byte) {
	req := f.request(body, custody.RolePayment, f.payHash)
	return f.send(f.signer(), req, envelopeport.ViaNetwork), req.TxBody
}

// A member is shown what leaves the shared wallet, worked out by his own device.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-PR-002
func TestAMemberSignsForHisSharedWalletOverASession(t *testing.T) {
	f := newShared(t)
	h, _ := f.ask(f.spend(f.addr, nil, f.in))
	f.accepted(h)
	rv := f.review()
	s := rv.Flow.Shared
	if s == nil || s.Name != "ours" || s.Required != 2 || s.Members != 3 || s.Inputs != 1 || s.InputLovelace != 100_000_000 ||
		s.BackLovelace != 69_800_000 || s.NetLovelace != 30_200_000 {
		t.Fatalf("%+v", s)
	}
	if rv.Flow.NetLovelace != 0 || rv.Flow.Outputs[0].Back || !rv.Flow.Outputs[1].Back || rv.Flow.ScriptInputs != 0 {
		t.Errorf("%+v", rv.Flow)
	}
	a, err := rv.Approval()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.signer().Approve(ctx, a); err != nil {
		t.Fatal(err)
	}
}

// Every body that is more than a payment out of one shared wallet of the member's is
// refused in silence.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-PR-004
func TestAttackMoreThanAPaymentOfTheSharedWallet(t *testing.T) {
	foreign := chain.Utxo{TxID: chain.TxID{0xf1}, Lovelace: 40_000_000}
	rewards := func(f *sharedFixture, script bool) func(*txbuild.BodySpec) {
		return func(s *txbuild.BodySpec) {
			if script {
				b := append([]byte{0xf0}, append([]byte{0x52}, make([]byte, 27)...)...)
				a, err := chain.Bech32Encode("stake_test", b)
				if err != nil {
					f.t.Fatal(err)
				}
				s.Withdrawals = []txbuild.Withdrawal{{Reward: chain.StakeAddress(a), Script: true, Credential: stake.KeyHash{0x52}, Amount: 5}}
				return
			}
			s.Withdrawals = []txbuild.Withdrawal{{Reward: f.rewards, Credential: stake.KeyHash(f.bobHash), Amount: 5}}
		}
	}
	for name, c := range map[string]struct {
		in     func(*sharedFixture) []chain.Utxo
		edit   func(*sharedFixture) func(*txbuild.BodySpec)
		before func(*sharedFixture)
	}{
		"a script that he does not have":       {in: func(f *sharedFixture) []chain.Utxo { return []chain.Utxo{f.inStrange} }},
		"beside a script that he has not":      {in: func(f *sharedFixture) []chain.Utxo { return []chain.Utxo{f.in, f.inStrange} }},
		"two of his shared wallets at once":    {in: func(f *sharedFixture) []chain.Utxo { return []chain.Utxo{f.in, f.in2} }},
		"beside money of his own":              {in: func(f *sharedFixture) []chain.Utxo { return []chain.Utxo{f.in, f.own} }},
		"beside the money of a stranger":       {in: func(f *sharedFixture) []chain.Utxo { return []chain.Utxo{f.in, foreign} }},
		"with a withdrawal of his own rewards": {edit: func(f *sharedFixture) func(*txbuild.BodySpec) { return rewards(f, false) }},
		"with the rewards of the wallet": {in: func(f *sharedFixture) []chain.Utxo { return []chain.Utxo{f.in2} },
			edit: func(f *sharedFixture) func(*txbuild.BodySpec) { return rewards(f, true) }},
		"with a certificate": {edit: func(f *sharedFixture) func(*txbuild.BodySpec) {
			cert, err := f.led.BuildCertificate(stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(f.bobHash), Pool: f.poolID})
			if err != nil {
				f.t.Fatal(err)
			}
			return func(s *txbuild.BodySpec) { s.Certificates = []stake.Certificate{cert} }
		}},
		"with a required signer": {edit: func(f *sharedFixture) func(*txbuild.BodySpec) {
			return func(s *txbuild.BodySpec) { s.RequiredSigners = []chain.KeyHash{f.payHash} }
		}},
		"his key is no member": {before: func(f *sharedFixture) { f.B.Shared[0].Members = [][28]byte{{1}, {2}, {3}} }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newShared(t)
			f.utxos.put(f.testnetAddr(other28), foreign)
			if c.before != nil {
				c.before(f)
			}
			in, edit := []chain.Utxo{f.in}, (func(*txbuild.BodySpec))(nil)
			if c.in != nil {
				in = c.in(f)
			}
			if c.edit != nil {
				edit = c.edit(f)
			}
			h, raw := f.ask(f.spend(f.addr, edit, in...))
			f.silentRefusal(h, party.RefuseScriptInput, raw)
		})
	}
}

// Minting is refused too: the member's key could be in the policy.
//
// spec: SPO-Xparty-SEC-604
func TestAPaymentOfASharedWalletMintsNothing(t *testing.T) {
	in := txview.ViewInput{TxID: [32]byte{1}}
	h := [28]byte{0x51}
	facts := party.FlowFacts{Role: custody.RolePayment, Key: [28]byte{9}, Checked: true,
		Shared: []party.SharedWallet{{Name: "ours", Address: "a", Script: h, Required: 1, Members: [][28]byte{{9}}}},
		Inputs: map[txview.ViewInput]party.ResolvedInput{in: {Script: true, Address: "a", Lovelace: 5}}}
	one, hash := uint64(1), [32]byte{1}
	for name, v := range map[string]txview.TxView{
		"nothing":     {},
		"mint":        {Mint: []txview.ViewAsset{{Quantity: 1}}},
		"vote":        {Votes: []txview.ViewVote{{}}},
		"proposal":    {Proposals: []txview.ViewProposal{{}}},
		"donation":    {Donation: &one},
		"plutus":      {ScriptDataHash: &hash},
		"collateral":  {CollateralInputs: []txview.ViewInput{in}},
		"a reference": {ReferenceInputs: []txview.ViewInput{in}},
	} {
		v.Inputs = []txview.ViewInput{in}
		fl, err := party.BuildFlow(v, facts)
		if err != nil {
			t.Fatal(err)
		}
		if _, refused := fl.Refusal(custody.RolePayment, true); refused != (name != "nothing") {
			t.Errorf("%s: refused %v, %v", name, refused, fl.ScriptParts)
		}
	}
	// A stake key is no member's signature of the wallet, whatever the list says.
	facts.Role = custody.RoleStake
	if fl, _ := party.BuildFlow(txview.TxView{Inputs: []txview.ViewInput{in}}, facts); fl.Shared != nil || fl.ScriptInputs != 1 {
		t.Errorf("%+v", fl)
	}
}

// A payment key signs over a session for nothing but a shared wallet; by file its
// holder's own money can be spent as before.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-SEC-600
func TestAttackPaymentOfOnesOwnMoneyOverASession(t *testing.T) {
	f := newShared(t)
	body := f.spend(f.payAddr, nil, f.own)
	h, raw := f.ask(body)
	f.silentRefusal(h, party.RefusePaymentByFile, raw)
	f.accepted(f.send(f.signer(), f.request(body, custody.RolePayment, f.payHash), envelopeport.ViaFile))
}

// An address with the wallet's script and another's stake part is not the wallet.
//
// spec: SPO-Xparty-SEC-604
func TestAHalfOwnAddressIsNotTheSharedWallet(t *testing.T) {
	f := newShared(t)
	half := walletAddr(t, 0x10, [28]byte{0x51}, [28]byte(f.bobHash)) // script payment part, a key's stake part
	h, _ := f.ask(f.spend(half, nil, f.in))
	f.accepted(h)
	fl := f.review().Flow
	if fl.Shared.BackLovelace != 0 || fl.Shared.NetLovelace != 100_000_000 || fl.Outputs[1].Back || !strings.Contains(fl.Outputs[1].Note, "stake part that is not the wallet's") {
		t.Errorf("a half-own address: %+v %+v", fl.Shared, fl.Outputs[1])
	}
}

// Inputs that his provider does not answer for are kept as not yet checked, and
// nothing can be approved until they are; what they turn out to be then decides.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-INV-201
func TestASharedWalletRequestWaitsForTheMembersOwnProvider(t *testing.T) {
	f := newShared(t)
	h, _ := f.ask(f.spend(f.addr, nil, f.in, chain.Utxo{TxID: chain.TxID{0x77}, Lovelace: 1}))
	if h.Effect != "stored-unchecked" {
		t.Fatalf("%+v", h)
	}
	if _, err := f.signer().ReviewRequest(ctx, h.Request); !errors.Is(err, multisig.ErrNotChecked) {
		t.Errorf("review: %v", err)
	}
}

// An approval holds for the request, the body and the wallet that were shown.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-INV-025
func TestAttackReplayOfAnApprovalOnAnotherBody(t *testing.T) {
	f := newShared(t)
	h, _ := f.ask(f.spend(f.addr, nil, f.in))
	f.accepted(h)
	a, err := f.review().Approval()
	if err != nil {
		t.Fatal(err)
	}
	// The wallet is another one than the one that was shown: gone, or a member less.
	was := f.B.Shared
	f.B.Shared = nil
	if _, err := f.signer().Approve(ctx, a); err == nil {
		t.Fatal("approved for a wallet that is not there")
	}
	f.B.Shared = []party.SharedWallet{was[0]}
	f.B.Shared[0].Required = 1
	if _, err := f.signer().Approve(ctx, a); err == nil {
		t.Fatal("approved for a wallet that changed")
	}
	f.B.Shared = was
	f.B.Shared[0].Required = 2
	if n := f.B.Gate.Count(); n != 0 {
		t.Fatalf("the gate was asked %d times", n)
	}
	if _, err := f.signer().Approve(ctx, a); err != nil {
		t.Fatal(err)
	}
	// The same approval again, now with a second body waiting: it signs nothing.
	pipe := partyrig.NewPipe(envelopeport.ViaNetwork)
	f.B.Outbox().Flush(ctx, pipe.Transport())
	pipe.Take()
	f.accepted(first(f.ask(f.spend(f.addr2, nil, f.in))))
	_, err = f.signer().Approve(ctx, a)
	f.B.Outbox().Flush(ctx, pipe.Transport())
	if out := pipe.Take(); err == nil && len(out) != 0 {
		t.Errorf("a used approval sent %d envelopes", len(out))
	}
	if pend, _ := f.signer().Pending(ctx); len(pend) != 1 {
		t.Errorf("the other request is not waiting any more: %+v", pend)
	}
}

func first(h multisig.Handled, _ []byte) multisig.Handled { return h }

// Two wallets of the same members, one with a stake part, have one script and two
// addresses. The member reads which of them pays, and that money which goes to the
// other leaves this one; money at an address that is neither is not a wallet's.
//
// spec: SPO-Xparty-SEC-604
func TestTwoWalletsOfOneScriptAreNotConfused(t *testing.T) {
	f := newShared(t)
	one := [28]byte{0x51}
	staked := walletAddr(t, 0x30, one, one)
	w := f.B.Shared[0]
	w.Name, w.Address = "staked", string(staked)
	f.B.Shared = append(f.B.Shared, w)
	in := chain.Utxo{TxID: chain.TxID{0x61}, Lovelace: 100_000_000}
	f.utxos.put(staked, in)
	h, _ := f.ask(f.spend(f.addr, nil, in))
	f.accepted(h)
	fl := f.review().Flow
	if s := fl.Shared; s.Name != "staked" || s.Address != string(staked) || s.BackLovelace != 0 || s.NetLovelace != 100_000_000 || fl.Outputs[1].Back || fl.Outputs[1].Note != "" {
		t.Errorf("%+v %+v", s, fl.Outputs[1])
	}
	f = newShared(t)
	f.utxos.put(walletAddr(t, 0x10, one, [28]byte(f.bobHash)), in)
	h, raw := f.ask(f.spend(f.addr, nil, in))
	f.silentRefusal(h, party.RefuseScriptInput, raw)
}

// The holder names the wallets that a coordinator may ask for. Unscoped does not stand
// for them, one wallet does not stand for another, and the grant gives nothing over the
// other keys.
//
// spec: SPO-Xparty-SEC-866, SPO-Xparty-INV-010
func TestAttackPaymentOfAWalletThatWasNotGranted(t *testing.T) {
	one := [28]byte{0x51}
	f := newShared(t)
	f.grant(true) // everything but a wallet
	h, raw := f.ask(f.spend(f.addr, nil, f.in))
	f.silentRefusal(h, party.RefuseOutOfScope, raw)

	f = newShared(t)
	f.grant(false, one)
	h, raw = f.ask(f.spend(f.addr2, nil, f.in2)) // the wallet he shares with others
	f.silentRefusal(h, party.RefuseOutOfScope, raw)
	req := f.request(f.builtBody(txbuild.BodySpec{Inputs: []chain.Utxo{f.own}, Outputs: []txbuild.Output{{Address: f.payAddr, Lovelace: 49_800_005}},
		Withdrawals: []txbuild.Withdrawal{{Reward: f.rewards, Credential: stake.KeyHash(f.bobHash), Amount: 5}}}), custody.RoleStake, f.bobHash)
	f.silentRefusal(f.send(f.signer(), req, envelopeport.ViaNetwork), party.RefuseOutOfScope, req.TxBody)

	h, _ = f.ask(f.spend(f.addr, nil, f.in))
	f.accepted(h)
	a, err := f.review().Approval()
	if err != nil {
		t.Fatal(err)
	}
	f.grant(true, [28]byte{0x52}) // taken back while he reads
	if _, err := f.signer().Approve(ctx, a); !errors.Is(err, multisig.ErrReviewStale) {
		t.Errorf("approved: %v", err)
	}
}

// Which wallet it is can be known only later, when the provider answers. The grant is
// held against it then.
//
// spec: SPO-Xparty-SEC-866, SPO-Xparty-INV-201
func TestAttackAWalletThatWasNotGrantedIsRefusedWhenItIsKnown(t *testing.T) {
	f := newShared(t)
	f.grant(false, [28]byte{0x51})
	late := chain.Utxo{TxID: chain.TxID{0x78}, Lovelace: 100_000_000}
	if h, _ := f.ask(f.spend(f.addr2, nil, late)); h.Effect != "stored-unchecked" {
		t.Fatalf("%+v", h)
	}
	f.utxos.put(f.addr2, late)
	got, err := f.signer().Recheck(ctx)
	if err != nil || len(got.Ready) != 0 || len(got.Refused) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	f = newShared(t)
	f.grant(true)
	h, raw := f.ask(f.spend(f.addr, nil, late))
	f.refusal(h, party.RefuseOutOfScope, raw) // no wallet at all: not even kept; what is sent is the notice that every request gets
}

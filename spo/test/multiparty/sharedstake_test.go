package multiparty

import (
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// The attacks on a member of a shared wallet who is asked over a session for an action
// with its stake part: a delegation, a withdrawal of its rewards, a deregistration. The
// wallet is bob's "other" of newShared, 2 of 3 with its own stake part (header 0x30,
// script 0x52 twice). Every body here is built directly, as a hostile coordinator would,
// and not by the use case that builds the honest one.

var stakeScript = [28]byte{0x52}

// cert is the certificate of spec, as the ledger adapter writes it.
func (f *sharedFixture) cert(spec stake.Spec) stake.Certificate {
	f.t.Helper()
	c, err := f.led.BuildCertificate(spec)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// walletCert is a certificate of the kind on the stake credential of the script h, in
// the form that `wallet shared delegate` and `deregister` write.
func (f *sharedFixture) walletCert(kind stake.CertKind, h [28]byte) stake.Certificate {
	spec := stake.Spec{Kind: kind, Stake: stake.KeyHash(h), Script: true}
	switch kind {
	case stake.CertRegistration, stake.CertDeregistration:
		spec.Deposit = 2_000_000
	case stake.CertPoolDelegation:
		spec.Pool = f.poolID
	case stake.CertVoteDelegation:
		spec.DRep = stake.DRep{Kind: stake.DRepAbstain}
	}
	return f.cert(spec)
}

// scriptReward is the reward account of the script h.
func (f *sharedFixture) scriptReward(h [28]byte) chain.StakeAddress {
	f.t.Helper()
	a, err := chain.Bech32Encode("stake_test", append([]byte{0xf0}, h[:]...))
	if err != nil {
		f.t.Fatal(err)
	}
	return chain.StakeAddress(a)
}

func (f *sharedFixture) withdraw(h [28]byte, amount chain.Lovelace) txbuild.Withdrawal {
	return txbuild.Withdrawal{Reward: f.scriptReward(h), Script: true, Credential: stake.KeyHash(h), Amount: amount}
}

// stakeAction is a body that spends the wallet's input in2 with these parts, every
// lovelace back to the wallet's address unless edit says otherwise.
func (f *sharedFixture) stakeAction(edit func(*txbuild.BodySpec), certs []stake.Certificate, w ...txbuild.Withdrawal) txbuild.TxBody {
	s := txbuild.BodySpec{Inputs: []chain.Utxo{f.in2}, Fee: 200_000, Certificates: certs, Withdrawals: w,
		Outputs: []txbuild.Output{{Address: f.addr2, Lovelace: 97_800_000}}}
	if edit != nil {
		edit(&s)
	}
	return f.builtBody(s)
}

func (f *sharedFixture) delegation() []stake.Certificate {
	return []stake.Certificate{f.walletCert(stake.CertRegistration, stakeScript), f.walletCert(stake.CertPoolDelegation, stakeScript),
		f.walletCert(stake.CertVoteDelegation, stakeScript)}
}

// The three stake actions, each as `wallet shared delegate`, `claim-rewards` and
// `deregister` write it: accepted from a coordinator that was granted the wallet and
// nothing else (no pool, not unscoped); the review says what each does, from the
// member's own device; approve signs.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-607, SPO-Xparty-PR-608, SPO-Xparty-SEC-866
func TestAMemberSignsAStakeActionOfHisSharedWalletOverASession(t *testing.T) {
	for name, c := range map[string]struct {
		body  func(*sharedFixture) txbuild.TxBody
		check func(*testing.T, party.SharedBody)
	}{
		"a delegation": {func(f *sharedFixture) txbuild.TxBody { return f.stakeAction(nil, f.delegation()) },
			func(t *testing.T, b party.SharedBody) {
				if b.Action != party.SharedDelegation || !b.Registers || b.Deposit != 2_000_000 || b.Pool == nil || b.DRep != "always-abstain" {
					t.Errorf("%+v", b)
				}
			}},
		"a withdrawal of the rewards": {func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, nil, f.withdraw(stakeScript, 7_000_000))
		}, func(t *testing.T, b party.SharedBody) {
			if b.Action != party.SharedWithdrawal || b.Rewards != 7_000_000 || b.Account == "" {
				t.Errorf("%+v", b)
			}
		}},
		"a deregistration": {func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, []stake.Certificate{f.walletCert(stake.CertDeregistration, stakeScript)})
		}, func(t *testing.T, b party.SharedBody) {
			if b.Action != party.SharedDeregistration || b.Refund != 2_000_000 {
				t.Errorf("%+v", b)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newShared(t)
			f.grant(false, stakeScript)
			h, _ := f.ask(c.body(f))
			f.accepted(h)
			rv := f.review()
			s := rv.Flow.Shared
			if s == nil || s.Name != "other" || s.Inputs != 1 || rv.Flow.ScriptInputs != 0 || len(rv.Flow.ScriptParts) != 0 {
				t.Fatalf("%+v %+v", s, rv.Flow)
			}
			c.check(t, s.Does)
			a, err := rv.Approval()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.signer().Approve(ctx, a); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Every body beside the three shapes is refused in silence, and so is a stake action of
// a wallet that is not the member's to sign for.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-607, SPO-Xparty-PR-004
func TestAttackMoreThanAStakeActionOfTheSharedWallet(t *testing.T) {
	foreign := chain.Utxo{TxID: chain.TxID{0xf2}, Lovelace: 40_000_000}
	for name, c := range map[string]func(f *sharedFixture) txbuild.TxBody{
		"a smuggled second certificate of his own stake key": func(f *sharedFixture) txbuild.TxBody {
			own := f.cert(stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(f.bobHash), Pool: f.otherID})
			return f.stakeAction(nil, append(f.delegation(), own))
		},
		"a smuggled second delegation of the wallet": func(f *sharedFixture) txbuild.TxBody {
			again := f.cert(stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(stakeScript), Script: true, Pool: f.otherID})
			return f.stakeAction(nil, append(f.delegation(), again))
		},
		"a delegation of another script's credential": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, []stake.Certificate{f.walletCert(stake.CertPoolDelegation, [28]byte{0x53})})
		},
		"a delegation of the enterprise wallet's script, which has no stake part": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, []stake.Certificate{f.walletCert(stake.CertPoolDelegation, [28]byte{0x51})})
		},
		"a withdrawal to an address outside the wallet": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) {
				s.Outputs = []txbuild.Output{{Address: f.testnetAddr(other28), Lovelace: 7_000_000}, {Address: f.addr2, Lovelace: 99_800_000}}
			}, nil, f.withdraw(stakeScript, 7_000_000))
		},
		"a withdrawal to the member's own address": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) {
				s.Outputs = []txbuild.Output{{Address: f.payAddr, Lovelace: 7_000_000}, {Address: f.addr2, Lovelace: 99_800_000}}
			}, nil, f.withdraw(stakeScript, 7_000_000))
		},
		"a withdrawal of another script's rewards": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, nil, f.withdraw([28]byte{0x53}, 7_000_000))
		},
		"a refund to a stranger": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) { s.Outputs[0].Address = f.testnetAddr(other28) },
				[]stake.Certificate{f.walletCert(stake.CertDeregistration, stakeScript)})
		},
		"a delegation with a withdrawal": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, f.delegation(), f.withdraw(stakeScript, 7_000_000))
		},
		"a deregistration with a delegation": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, []stake.Certificate{f.walletCert(stake.CertDeregistration, stakeScript), f.walletCert(stake.CertPoolDelegation, stakeScript)})
		},
		"a registration alone": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(nil, []stake.Certificate{f.walletCert(stake.CertRegistration, stakeScript)})
		},
		"the member's own input": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) { s.Inputs = append(s.Inputs, f.own) }, f.delegation())
		},
		"a stranger's input": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) { s.Inputs = append(s.Inputs, foreign) }, f.delegation())
		},
		"the money of the enterprise wallet of his": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) { s.Inputs = []chain.Utxo{f.in} }, f.delegation())
		},
		"a pool registration dressed as a stake action": func(f *sharedFixture) txbuild.TxBody {
			reg, err := native.Ledger{}.BuildPoolRegistration(pool.RegistrationSpec{Operator: chain.PoolID(stakeScript), VrfKeyHash: [32]byte{7},
				Pledge: 1_000_000, Cost: 340_000_000, Margin: chain.Rational{Num: 1, Den: 100}, RewardAccount: stake.KeyHash(stakeScript),
				Owners: []stake.KeyHash{stake.KeyHash(stakeScript)}})
			if err != nil {
				f.t.Fatal(err)
			}
			return f.stakeAction(nil, []stake.Certificate{reg.Attachment(500_000_000)})
		},
		"a pool registration beside a delegation": func(f *sharedFixture) txbuild.TxBody {
			reg, err := native.Ledger{}.BuildPoolRegistration(pool.RegistrationSpec{Operator: chain.PoolID(stakeScript), VrfKeyHash: [32]byte{7},
				Pledge: 1_000_000, Cost: 340_000_000, Margin: chain.Rational{Num: 1, Den: 100}, RewardAccount: stake.KeyHash(f.bobHash),
				Owners: []stake.KeyHash{stake.KeyHash(f.bobHash)}})
			if err != nil {
				f.t.Fatal(err)
			}
			return f.stakeAction(nil, []stake.Certificate{f.walletCert(stake.CertPoolDelegation, stakeScript), reg.Attachment(500_000_000)})
		},
		"a delegation that burns the wallet as fee": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) {
				s.Fee, s.Outputs = 96_000_000, []txbuild.Output{{Address: f.addr2, Lovelace: 2_000_000}}
			}, []stake.Certificate{f.walletCert(stake.CertVoteDelegation, stakeScript)})
		},
		"a required signer beside a delegation": func(f *sharedFixture) txbuild.TxBody {
			return f.stakeAction(func(s *txbuild.BodySpec) { s.RequiredSigners = []chain.KeyHash{f.bobHash} }, f.delegation())
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newShared(t)
			f.utxos.put(f.testnetAddr(other28), foreign)
			h, raw := f.ask(c(f))
			f.silentRefusal(h, party.RefuseScriptInput, raw)
		})
	}
}

// A stake action of a wallet that bob does not hold, or holds and his key is not a
// member of, is a script's; a stake key asked for the wallet's credential is the
// script's stake slot, which is by file.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-600, SPO-Xparty-PR-004
func TestAttackAStakeActionOfAWalletThatIsNotHis(t *testing.T) {
	f := newShared(t)
	f.B.Shared = f.B.Shared[:1] // he does not hold "other"
	h, raw := f.ask(f.stakeAction(nil, f.delegation()))
	f.silentRefusal(h, party.RefuseScriptInput, raw)

	f = newShared(t)
	f.B.Shared[1].Members = [][28]byte{{1}, {2}, {3}}
	h, raw = f.ask(f.stakeAction(nil, f.delegation()))
	f.silentRefusal(h, party.RefuseScriptInput, raw)

	f = newShared(t)
	f.B.AddKnownKey(custody.RoleStake, "wallet-stake", stakeScript)
	req := f.request(f.stakeAction(nil, f.delegation()), custody.RoleStake, chain.KeyHash(stakeScript))
	h = f.send(f.signer(), req, envelopeport.ViaNetwork)
	if !h.Refused && h.Effect != "refused" {
		t.Fatalf("a stake key asked for the wallet's script: %+v", h)
	}
	if pend, _ := f.signer().Pending(ctx); len(pend) != 0 {
		t.Fatal("it waits for a decision")
	}
}

// The grant of the wallet is what lets a coordinator ask for its stake actions: neither
// Unscoped, a pool in the scope nor another wallet stands for it, and a grant taken
// back while he reads voids the approval.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-SEC-866
func TestAttackAStakeActionOfAWalletThatWasNotGranted(t *testing.T) {
	f := newShared(t)
	f.B.SetScope("coordinator", party.Scope{KeyRoles: []custody.Role{custody.RolePayment, custody.RoleStake}, Unscoped: true,
		Pools: []string{f.bech}, Wallets: [][28]byte{{0x51}}})
	h, raw := f.ask(f.stakeAction(nil, f.delegation()))
	f.silentRefusal(h, party.RefuseOutOfScope, raw)

	f = newShared(t)
	f.grant(false, stakeScript)
	h, _ = f.ask(f.stakeAction(nil, nil, f.withdraw(stakeScript, 7_000_000)))
	f.accepted(h)
	a, err := f.review().Approval()
	if err != nil {
		t.Fatal(err)
	}
	f.grant(true, [28]byte{0x51})
	if _, err := f.signer().Approve(ctx, a); !errors.Is(err, multisig.ErrReviewStale) {
		t.Errorf("approved: %v", err)
	}
}

// An input that his provider cannot resolve keeps the request unchecked: it can be
// neither reviewed nor approved. When the provider answers, the rule decides: the
// wallet's money makes it ready, a stranger's refuses it.
//
// spec: SPO-Xparty-SEC-607, SPO-Xparty-INV-201
func TestAStakeActionWaitsForTheMembersOwnProvider(t *testing.T) {
	late := chain.Utxo{TxID: chain.TxID{0x79}, Lovelace: 1_000_000}
	for _, c := range []struct {
		at    func(*sharedFixture) chain.Address
		ready bool
	}{{func(f *sharedFixture) chain.Address { return f.addr2 }, true}, {func(f *sharedFixture) chain.Address { return f.testnetAddr(other28) }, false}} {
		f := newShared(t)
		h, _ := f.ask(f.stakeAction(func(s *txbuild.BodySpec) { s.Inputs = append(s.Inputs, late) }, f.delegation()))
		if h.Effect != "stored-unchecked" {
			t.Fatalf("%+v", h)
		}
		if _, err := f.signer().ReviewRequest(ctx, h.Request); !errors.Is(err, multisig.ErrNotChecked) {
			t.Fatalf("review: %v", err)
		}
		f.utxos.put(c.at(f), late)
		got, err := f.signer().Recheck(ctx)
		if err != nil || (len(got.Ready) == 1) != c.ready || (len(got.Refused) == 1) == c.ready {
			t.Fatalf("ready %v: %+v %v", c.ready, got, err)
		}
	}
}

// A request that arrives again is the one already held: it waits once, is answered
// with the stored response once it was approved, and is never signed again; an
// approval holds for the one body that was shown.
//
// spec: SPO-Xparty-SEC-606, SPO-Xparty-INV-007, SPO-Xparty-INV-017, SPO-Xparty-INV-025
func TestAttackReplayedStakeActionRequest(t *testing.T) {
	f := newShared(t)
	req := f.request(f.stakeAction(nil, f.delegation()), custody.RolePayment, f.payHash)
	env := seal(t, f.world, req)
	if h, err := f.signer().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); err != nil || h.Effect != "stored" {
		t.Fatalf("%+v %v", h, err)
	}
	if h, err := f.signer().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); err != nil || h.Effect != "duplicate" {
		t.Fatalf("again while it waits: %+v %v", h, err)
	}
	if pend, _ := f.signer().Pending(ctx); len(pend) != 1 {
		t.Fatalf("pending %+v", pend)
	}
	a, err := f.review().Approval()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.signer().Approve(ctx, a); err != nil {
		t.Fatal(err)
	}
	signed := f.B.Gate.Count()
	if h, err := f.signer().Handle(ctx, partyrig.Received(env, envelopeport.ViaNetwork)); err != nil || h.Effect != "response-resent" {
		t.Fatalf("again once answered: %+v %v", h, err)
	}
	if _, err := f.signer().Approve(ctx, a); err == nil {
		t.Error("the used approval signs again")
	}
	if f.B.Gate.Count() != signed {
		t.Errorf("signed again: %d, was %d", f.B.Gate.Count(), signed)
	}
	// Another delegation, to another pool, does not take the approval of this one.
	f.accepted(first(f.ask(f.stakeAction(nil, []stake.Certificate{f.cert(stake.Spec{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash(stakeScript),
		Script: true, Pool: f.otherID})}))))
	if _, err := f.signer().Approve(ctx, a); err == nil {
		t.Error("the approval of one delegation signed another")
	}
}

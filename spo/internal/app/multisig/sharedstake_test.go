package multisig_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// stakeBody is a transaction of the staked club with these certificates and
// withdrawals, the script in its witness set and everything back to the wallet; edit
// may change it afterwards.
func (c *club) stakeBody(certs []stake.Spec, withdraw chain.Lovelace, edit func(*txbuild.BodySpec)) txbuild.TxBody {
	c.t.Helper()
	h := c.wallet.ScriptHash()
	return c.body(func(s *txbuild.BodySpec) {
		s.SpendScripts = [][]byte{c.wallet.ScriptJSON()}
		for _, spec := range certs {
			spec.Stake, spec.Script = stake.KeyHash(h), true
			cert, err := native.Ledger{}.BuildCertificate(spec)
			if err != nil {
				c.t.Fatal(err)
			}
			s.Certificates = append(s.Certificates, cert)
		}
		if withdraw > 0 {
			acct, err := c.wallet.StakeAddress(0)
			if err != nil {
				c.t.Fatal(err)
			}
			s.Withdrawals = []txbuild.Withdrawal{{Reward: acct, Script: true, Credential: stake.KeyHash(h), Amount: withdraw}}
		}
		if edit != nil {
			edit(s)
		}
	}, c.addr())
}

var clubPool = chain.PoolID{0x9a}

// The coordinator asks the members of a shared wallet for its stake actions over a
// session as for a payment (SPO-Xparty-INV-605): a delegation, a withdrawal of the
// rewards and a deregistration each go to two of them, and two answers complete it.
//
// spec: SPO-Xparty-INV-609, SPO-Xparty-SEC-606
func TestTheMembersAreAskedForAStakeActionOverASession(t *testing.T) {
	for name, body := range map[string]func(*club) txbuild.TxBody{
		"a delegation": func(c *club) txbuild.TxBody {
			return c.stakeBody([]stake.Spec{{Kind: stake.CertRegistration, Deposit: 2_000_000}, {Kind: stake.CertPoolDelegation, Pool: clubPool},
				{Kind: stake.CertVoteDelegation, DRep: stake.DRep{Kind: stake.DRepAbstain}}}, 0, nil)
		},
		"a withdrawal": func(c *club) txbuild.TxBody { return c.stakeBody(nil, 7_000_000, nil) },
		"a deregistration": func(c *club) txbuild.TxBody {
			return c.stakeBody([]stake.Spec{{Kind: stake.CertDeregistration, Deposit: 2_000_000}}, 0, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newClubOf(t, true)
			ref, err := c.open("stake", func(in *txflow.Collecting) { in.Body = body(c) })
			if err != nil {
				t.Fatal(err)
			}
			c.ask(ref, "ann")
			c.ask(ref, "bea")
			if h := c.approve("ann"); h.Refused || h.Complete {
				t.Fatalf("%+v", h)
			}
			if h := c.approve("bea"); h.Refused || !h.Complete {
				t.Fatalf("%+v", h)
			}
		})
	}
}

// A collection of a shared wallet whose body the members' rule would refuse is given to
// no party and sent to nobody: the coordinator says that it is signed by file, and why.
// This side holds the body to the same rule that each member's device does.
//
// spec: SPO-Xparty-INV-609, SPO-Xparty-SEC-606, SPO-Xparty-SEC-607
func TestAttackAStakeActionThatTheMembersWouldRefuseIsNotSent(t *testing.T) {
	other := chain.Address("")
	for name, c := range map[string]struct {
		certs    []stake.Spec
		withdraw chain.Lovelace
		edit     func(*club, *txbuild.BodySpec)
		why      string
	}{
		"a smuggled second delegation": {certs: []stake.Spec{{Kind: stake.CertPoolDelegation, Pool: clubPool}, {Kind: stake.CertPoolDelegation, Pool: chain.PoolID{1}}},
			why: "delegates a second time"},
		"a withdrawal to an address outside the wallet": {withdraw: 7_000_000, edit: func(c *club, s *txbuild.BodySpec) {
			s.Outputs = append(s.Outputs, txbuild.Output{Address: other, Lovelace: 7_000_000})
		}, why: "output 2 goes to"},
		"a deregistration and a delegation": {certs: []stake.Spec{{Kind: stake.CertDeregistration, Deposit: 2_000_000}, {Kind: stake.CertPoolDelegation, Pool: clubPool}},
			why: "a deregistration together with"},
		"a delegation with a withdrawal": {certs: []stake.Spec{{Kind: stake.CertPoolDelegation, Pool: clubPool}}, withdraw: 1,
			why: "a withdrawal together with"},
		"a delegation that burns the wallet as fee": {certs: []stake.Spec{{Kind: stake.CertVoteDelegation, DRep: stake.DRep{Kind: stake.DRepAbstain}}},
			edit: func(c *club, s *txbuild.BodySpec) { s.Fee, s.Outputs[0].Lovelace = 98_000_000, 2_000_000 },
			why:  "a fee of 98000000 lovelace, above the 2000000 lovelace"},
	} {
		t.Run(name, func(t *testing.T) {
			cl := newClubOf(t, true)
			a, err := chain.Bech32Encode("addr_test", append([]byte{0x60}, make([]byte, 28)...)) // a stranger's key
			if err != nil {
				t.Fatal(err)
			}
			other = chain.Address(a)
			edit := func(s *txbuild.BodySpec) {
				if c.edit != nil {
					c.edit(cl, s)
				}
			}
			body := cl.stakeBody(c.certs, c.withdraw, edit)
			ref, err := cl.open("stake", func(in *txflow.Collecting) { in.Body = body })
			if err != nil {
				t.Fatal(err)
			}
			_, err = cl.C.Coordinator().Assign(ctx, ref, "ann", "ann")
			if !errors.Is(err, multisig.ErrNotAssignable) || !errors.Is(err, multisig.ErrSharedByFile) || !strings.Contains(err.Error(), c.why) {
				t.Fatalf("assigned: %v", err)
			}
			// A slot that names its party when the collection is opened is held to the
			// rule before its request is sealed.
			ref, err = cl.open("named", func(in *txflow.Collecting) {
				in.Body = body
				in.Slots[0].Party = cl.C.FingerprintOf("ann")
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := cl.C.Coordinator().RequestSignatures(ctx, multisig.RequestInput{Ref: ref, Purpose: "stake"}, cl.to.Transport())
			if err != nil {
				t.Fatal(err)
			}
			if sent := cl.to.Take(); len(sent) != 0 {
				t.Fatalf("%d requests were sent", len(sent))
			}
			if len(res) == 0 || res[0].Status != multisig.SlotRefused || !errors.Is(res[0].Err, multisig.ErrSharedByFile) {
				t.Fatalf("%+v", res)
			}
			if !cl.C.HasEvent("request-not-created", c.why) {
				t.Errorf("no event: %v", cl.C.Events())
			}
		})
	}
}

package party

import (
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// SharedWallet is a shared wallet that this signer has stored: the hash of its script,
// worked out from the public keys that the signer compared with the other members when
// it made the wallet. Nothing in it comes from a request.
type SharedWallet struct {
	Name     string
	Address  string
	Script   [28]byte
	Required int
	Members  [][28]byte
}

// SharedFlow is the money of a shared wallet that a body moves. It is there only when
// the key asked for is a payment key of a member of that wallet.
type SharedFlow struct {
	Name     string
	Address  string
	Script   [28]byte
	Required int
	Members  int
	Inputs   int
	// InputLovelace is what is spent of it, BackLovelace what returns to its address,
	// and NetLovelace the difference, the fee included. Negative arrives.
	InputLovelace, BackLovelace uint64
	NetLovelace                 int64
	NetAssets                   []NetAsset
	// Does is what the body does with the wallet, read from the body by SharedBodyOf.
	Does SharedBody
}

// SharedAction is what a body does with the one shared wallet that it spends. These
// four are all that a member signs over a session; anything else is by file.
type SharedAction string

// The actions.
const (
	SharedPayment        SharedAction = "payment"        // SPO-Xparty-SEC-604
	SharedDelegation     SharedAction = "delegation"     // SPO-Xparty-SEC-606
	SharedWithdrawal     SharedAction = "withdrawal"     // SPO-Xparty-SEC-606
	SharedDeregistration SharedAction = "deregistration" // SPO-Xparty-SEC-606
)

// SharedBody is what a body does with a shared wallet, beside spending it. The fields
// after Action are those of its stake part, set for that action only.
type SharedBody struct {
	Action SharedAction
	// A delegation: Registers when it first registers the stake address and pays
	// Deposit; the pool it delegates to, and the DRep it gives the votes to.
	Registers bool      `json:",omitempty"`
	Deposit   uint64    `json:",omitempty"`
	Pool      *[28]byte `json:",omitempty"`
	DRep      string    `json:",omitempty"`
	// A withdrawal: Rewards from the reward account Account.
	Rewards uint64 `json:",omitempty"`
	Account string `json:",omitempty"`
	// A deregistration: the deposit that returns.
	Refund uint64 `json:",omitempty"`
}

// A certificate of a stake action of a shared wallet, by its place in the shape.
type sharedPart int

const (
	partRegister sharedPart = iota + 1
	partPool
	partVote
	partDeregister
)

// sharedCerts is the table of SPO-Xparty-SEC-606: the certificates that a member signs
// over a session for the stake part of its shared wallet, by their ledger tag, with the
// kind that the decoder gives that tag. They are the Conway forms that `wallet shared
// delegate` and `deregister` write: a registration that states its deposit (7), a
// delegation to a pool (2), a delegation of the votes (9) and a deregistration that
// states its refund (8). Every other tag is refused: the ones the decoder knows today (the
// forms without a deposit 0 and 1, a pool's registration 3 and retirement 4, the combined
// certificates 10 to 13, the committee's 14 and 15, the DRep's 16 to 18) and every one
// it may know later, until somebody decides that it belongs here.
var sharedCerts = map[uint]struct {
	kind string
	part sharedPart
}{
	2: {txview.CertStakeDelegation, partPool},
	7: {txview.CertStakeRegistration, partRegister},
	8: {txview.CertStakeDeregistration, partDeregister},
	9: {txview.CertVoteDelegation, partVote},
}

// SharedCertTags are the certificate tags of sharedCerts, for a test that holds every
// tag against it.
func SharedCertTags() []uint {
	var out []uint
	for t := range sharedCerts {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

// HasOwnStakePart reports that the address of w is the base address whose payment and
// stake credential are both its script (SPO-Xparty-PRE-603): only then is the stake
// credential of the script this wallet's. The wallet of the same members without a
// stake part has the same script, and its address names no stake at all.
func (w SharedWallet) HasOwnStakePart() bool {
	_, b, err := chain.Bech32Decode(w.Address)
	return err == nil && len(b) == 57 && b[0]>>4 == 3 && [28]byte(b[1:29]) == w.Script && [28]byte(b[29:57]) == w.Script
}

// StakeCredential is the credential of the wallet's stake part as a certificate names it.
func (w SharedWallet) StakeCredential() string { return "script:" + hex.EncodeToString(w.Script[:]) }

// IsRewardAccount reports that account is the reward account of the wallet's script.
// Its network is held against the workspace's by the view's own check.
func (w SharedWallet) IsRewardAccount(account string) bool {
	_, b, err := chain.Bech32Decode(account)
	return err == nil && len(b) == 29 && b[0]>>4 == 0xf && [28]byte(b[1:]) == w.Script
}

// StakedScriptAddress is the address of a shared wallet with a stake part whose script
// has the hash h, on the network (0 test, 1 main): what a coordinator, which knows the
// script from the witness set, holds the outputs of a stake action against.
func StakedScriptAddress(h [28]byte, network uint8) (string, error) {
	hrp := "addr_test"
	if network == 1 {
		hrp = "addr"
	}
	return chain.Bech32Encode(hrp, append(append([]byte{0x30 | network&0x0f}, h[:]...), h[:]...))
}

// SharedBodyOf is the one rule for what a body that spends the shared wallet w may do
// beside spending it, when a member is asked over a session: it is exactly one of four
// shapes, and every other body is refused. It returns what the body does and, when it
// is none of the four, every reason why; a body with a reason is refused in silence
// (RefuseScriptInput). It reads the body alone: which inputs are the wallet's is
// decided by BuildFlow, from the signer's own chain view, and the coordinator holds a
// collection against this same function before it asks.
//
//   - A payment (SPO-Xparty-SEC-604): no certificate and no withdrawal; the outputs
//     are where the money goes, and the review says where each goes.
//   - A delegation (SPO-Xparty-SEC-606): at most one registration that states its
//     deposit, first, then a delegation to a pool, a delegation of the votes or both,
//     each at most once, all on the wallet's own stake credential; no withdrawal.
//   - A withdrawal: one withdrawal of more than nothing from the wallet's own reward
//     account; no certificate.
//   - A deregistration: one deregistration of the wallet's stake credential that
//     states its refund; no withdrawal.
//
// For each of the three stake actions the wallet has its own stake part
// (HasOwnStakePart), and every output goes back to exactly its address: what a stake
// action gives back, the change, the rewards or the deposit, goes nowhere else; there is
// at least one output, and the fee is at most SharedStakeFeeLimit. In
// every shape there is no vote, governance action, mint, required signer, Plutus
// script, collateral, reference input or gift to the treasury.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-SEC-606, SPO-Xparty-SEC-607
func SharedBodyOf(v txview.TxView, w SharedWallet) (SharedBody, []string) {
	var out []string
	refuse := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	count := func(n int, what string) {
		if n > 0 {
			refuse("%d %s beside the money of a shared wallet", n, what)
		}
	}
	count(len(v.Votes), "vote(s)")
	count(len(v.Proposals), "governance action(s)")
	count(len(v.Mint), "minted or burned token(s)")
	count(len(v.RequiredSigners), "required signer(s)")
	count(len(v.CollateralInputs)+len(v.ReferenceInputs), "collateral or reference input(s)")
	if v.CollateralReturn != nil || v.TotalCollateral != nil {
		count(1, "collateral return or total collateral")
	}
	if v.ScriptDataHash != nil {
		count(1, "Plutus script")
	}
	if v.Donation != nil {
		count(1, "gift to the treasury")
	}
	b := SharedBody{Action: SharedPayment}
	if len(v.Certificates) == 0 && len(v.Withdrawals) == 0 {
		return b, out
	}
	name := w.Name
	if !w.HasOwnStakePart() {
		refuse("%d certificate(s) and %d withdrawal(s) for a shared wallet whose address has no stake part of its own script", len(v.Certificates), len(v.Withdrawals))
		return b, out
	}
	cred := w.StakeCredential()
	var parts []sharedPart
	for i, c := range v.Certificates {
		t, known := sharedCerts[c.Tag]
		switch {
		case !known || t.kind != c.Kind:
			refuse("certificate %d is a %s certificate (tag %d), which a shared wallet signs by file", i+1, c.Kind, c.Tag)
			continue
		case c.Credential != cred:
			refuse("certificate %d, a %s certificate, is on %s and not on the stake credential of the shared wallet %s", i+1, c.Kind, c.Credential, name)
			continue
		case c.HotCredential != "" || c.Anchor != nil || c.PoolReg != nil || c.Epoch != nil:
			refuse("certificate %d, a %s certificate, has fields that such a certificate does not have", i+1, c.Kind)
			continue
		}
		ok := true
		switch t.part {
		case partRegister, partDeregister:
			ok = c.Deposit != nil && !c.HasPool && c.DRep == ""
		case partPool:
			ok = c.HasPool && c.DRep == "" && c.Deposit == nil
		case partVote:
			ok = c.DRep != "" && !c.HasPool && c.Deposit == nil
		}
		if !ok {
			refuse("certificate %d, a %s certificate, is not in the form that a shared wallet's is", i+1, c.Kind)
			continue
		}
		parts = append(parts, t.part)
	}
	for _, x := range v.Withdrawals {
		if !w.IsRewardAccount(x.Account) {
			refuse("a withdrawal from %s, which is not the reward account of the shared wallet %s", x.Account, name)
		}
	}
	switch {
	case len(v.Withdrawals) > 0:
		b.Action = SharedWithdrawal
		switch {
		case len(v.Certificates) > 0:
			refuse("a withdrawal together with %d certificate(s): a shared wallet withdraws, delegates or deregisters in a transaction of its own", len(v.Certificates))
		case len(v.Withdrawals) != 1:
			refuse("%d withdrawals: a shared wallet has one reward account", len(v.Withdrawals))
		case v.Withdrawals[0].Lovelace == 0:
			refuse("a withdrawal of nothing")
		default:
			b.Rewards, b.Account = v.Withdrawals[0].Lovelace, v.Withdrawals[0].Account
		}
	case slices.Contains(parts, partDeregister):
		b.Action = SharedDeregistration
		if len(v.Certificates) != 1 {
			refuse("a deregistration together with %d other certificate(s)", len(v.Certificates)-1)
		} else {
			b.Refund = *v.Certificates[0].Deposit
		}
	default:
		b.Action = SharedDelegation
		if len(parts) != len(v.Certificates) {
			break // refused above
		}
		for i, p := range parts {
			c := v.Certificates[i]
			switch {
			case p == partRegister && (i != 0 || len(parts) == 1):
				refuse("certificate %d registers the stake address, which a delegation does first, and only with a delegation", i+1)
			case p == partRegister:
				b.Registers, b.Deposit = true, *c.Deposit
			case p == partPool && b.Pool != nil, p == partVote && b.DRep != "":
				refuse("certificate %d delegates a second time", i+1)
			case p == partPool:
				pool := c.Pool
				b.Pool = &pool
			case p == partVote:
				b.DRep = c.DRep
			}
		}
	}
	for i, o := range v.Outputs {
		if o.Address != w.Address {
			refuse("output %d goes to %s, which is not the address of the shared wallet %s: what a stake action of it gives back goes there and nowhere else", i+1, o.Address, name)
		}
	}
	// What a stake action costs the wallet is its deposit, which the ledger holds to the
	// protocol's value, and the fee: the fee is bounded, and the change comes back.
	if len(v.Outputs) == 0 {
		refuse("a stake action of the shared wallet %s that returns nothing to it: its change goes back to the wallet's address, and such a transaction is signed by file", name)
	}
	if v.Fee > SharedStakeFeeLimit {
		refuse("a fee of %d lovelace, above the %d lovelace that a stake action of a shared wallet may pay over a session: such a transaction is signed by file", v.Fee, uint64(SharedStakeFeeLimit))
	}
	return b, out
}

// SharedStakeFeeLimit is the highest fee, in lovelace, of a stake action of a shared
// wallet that a member signs over a session (SPO-Xparty-SEC-607): 2 ada. Such a body
// carries no Plutus script and a few certificates; the largest transaction without
// scripts pays less than 1 ada on every public network. A payment has no such limit:
// its review is about where the money goes.
const SharedStakeFeeLimit = 2_000_000

// sharedInputs lists the inputs of a body that spends a shared wallet which are not
// that wallet's: no shape of SharedBodyOf needs them. Foreign money would make another's
// transaction of it, and the member's own money is signed for by file.
//
// spec: SPO-Xparty-SEC-604, SPO-Xparty-SEC-607
func sharedInputs(foreign, own int) []string {
	var out []string
	if foreign > 0 {
		out = append(out, fmt.Sprintf("%d input(s) that are neither the wallet's nor yours beside the money of a shared wallet", foreign))
	}
	if own > 0 {
		out = append(out, fmt.Sprintf("%d input(s) of your own money beside the money of a shared wallet", own))
	}
	return out
}

// memberStake reports that cred, a certificate credential or a reward account, is the
// stake part of a shared wallet of this signer that the key asked for is a member of.
// While the inputs are not resolved such a part is not yet refused as a script's: which
// wallet is spent, and so whether the part is that wallet's, is known only once they
// are, and the request can be neither reviewed nor approved before that
// (SPO-Xparty-INV-201). Then SharedBodyOf decides.
func (f FlowFacts) memberStake(cred, account string) bool {
	if f.Role != custody.RolePayment {
		return false
	}
	return slices.ContainsFunc(f.Shared, func(w SharedWallet) bool {
		return slices.Contains(w.Members, f.Key) && w.HasOwnStakePart() &&
			(cred != "" && cred == w.StakeCredential() || account != "" && w.IsRewardAccount(account))
	})
}

// AddressScript is the script hash of the payment part of a bech32 address; ok is
// false when that part is not plainly a script.
func AddressScript(addr string) (h [28]byte, ok bool) {
	_, b, err := chain.Bech32Decode(addr)
	if err != nil || len(b) < 29 {
		return h, false
	}
	switch b[0] >> 4 {
	case 1, 3, 5, 7:
		return [28]byte(b[1:29]), true
	}
	return h, false
}

// sharedWallet is the wallet of this signer whose money an input is, when the key asked
// for may sign for it: a payment key of a member. nil for every other script, and for
// every other key role, whose witness has nothing to do with a payment. The address is
// compared whole: a wallet with a stake part and one without have the same script.
func (f FlowFacts) sharedWallet(r ResolvedInput) *SharedWallet {
	if f.Role != custody.RolePayment || !r.Script {
		return nil
	}
	for i, w := range f.Shared {
		if w.Address == r.Address && slices.Contains(w.Members, f.Key) {
			return &f.Shared[i]
		}
	}
	return nil
}

// wallet is the stored shared wallet at the address; the zero value when there is none.
func (f FlowFacts) wallet(addr string) SharedWallet {
	for _, w := range f.Shared {
		if w.Address == addr {
			return w
		}
	}
	return SharedWallet{}
}

// isSharedAddress reports the address of one of this signer's own shared wallets.
func (f FlowFacts) isSharedAddress(a string) bool {
	return slices.ContainsFunc(f.Shared, func(w SharedWallet) bool { return w.Address == a })
}

// Package effect says in plain sentences what a transaction does: "Sends 25 ADA to
// bob, at address addr1...". The sentences are worked out from the decoded body, the
// one that is signed, and not from what somebody typed or says of it. So the maker of a
// payment, a peer who is asked for a signature and the holder of a cold key read the
// same words about the same bytes.
//
// The names are the caller's: a name in the workspace, an ADA Handle, or none. A
// sentence always has the whole address too, because a name is a help and the address
// is what the ledger pays.
package effect

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// NoName is what stands for a person or a place that has no name here.
const NoName = "an address with no name here"

// Facts is a body with what is known of the names in it. Every function may be nil.
// What they return is shown as it is: the caller has made it safe to show.
type Facts struct {
	View txview.TxView
	// Payer is the name of who pays, "" when that is not known.
	Payer string
	// Me is set for somebody who is asked to sign and does not pay: Returns then says
	// which outputs come to them, and nothing is called the change.
	Me bool
	// Returns reports an output that goes back to who pays: the change.
	Returns func(txview.ViewOutput) bool
	// Place names an address ("bob, from your address book"), "" for no name.
	Place func(address string) string
	// Key names a stake, DRep or committee credential ("key:<hex>"), "" for no name.
	Key func(credential string) string
	// Pool names a pool, "" for no name.
	Pool func(id [28]byte) string
	// Token says an amount of a token in words, "" for the package's own.
	Token func(a txview.ViewAsset) string
	// Quote makes text out of the body safe to show. Nil: hex for all but plain ASCII.
	Quote func(string) string
}

// Board is what a person reads before the details.
type Board struct {
	// Title names the kinds of transaction it is: "Payment", "Pool registration".
	Title string
	// Effects are the sentences, one for each thing it does.
	Effects []string
	// Cost is the sentence about the fee and what else is lost.
	Cost string
	// Unexplained names parts that no sentence covers. It is never left out: a board
	// that cannot say everything says that.
	Unexplained []string
}

// Ada is an amount as people write it: no trailing zeros, thousands apart.
func Ada(lovelace uint64) string {
	whole, rest := group(lovelace/1_000_000), lovelace%1_000_000
	if rest == 0 {
		return whole + " ADA"
	}
	return whole + "." + strings.TrimRight(fmt.Sprintf("%06d", rest), "0") + " ADA"
}

func group(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func (f Facts) quote(s string) string {
	if f.Quote != nil {
		return f.Quote(s)
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return "0x" + hex.EncodeToString([]byte(s))
		}
	}
	return s
}

func (f Facts) place(address string) string {
	name := ""
	if f.Place != nil {
		name = f.Place(address)
	}
	if name == "" {
		name = NoName
	}
	return name + ", address " + f.quote(address)
}

func (f Facts) token(a txview.ViewAsset) string {
	if f.Token != nil {
		if t := f.Token(a); t != "" {
			return t
		}
	}
	n := uint64(a.Quantity)
	if a.Quantity < 0 {
		n = -n
	}
	if len(a.Name) == 0 {
		return fmt.Sprintf("%s of the unnamed token of policy %x", group(n), a.Policy[:])
	}
	return fmt.Sprintf("%s of the token %q (policy %x)", group(n), f.quote(string(a.Name)), a.Policy[:])
}

func (f Facts) who(credential string) string {
	if f.Key != nil {
		if n := f.Key(credential); n != "" {
			return n
		}
	}
	kind, id, ok := strings.Cut(credential, ":")
	if !ok {
		return f.quote(credential)
	}
	if strings.Contains(kind, "script") {
		return "the script " + f.quote(id)
	}
	return "a key with no name here (" + f.quote(id) + ")"
}

func (f Facts) pool(id [28]byte) string {
	b := chain.PoolID(id).Bech32()
	if f.Pool != nil {
		if n := f.Pool(id); n != "" {
			return n + " (" + b + ")"
		}
	}
	return "the pool " + b
}

func (f Facts) vote(drep string) string {
	switch drep {
	case "always-abstain":
		return "always abstain"
	case "always-no-confidence":
		return "always no confidence"
	}
	return "the DRep " + f.who(drep)
}

// Describe works the board out.
func Describe(f Facts) Board {
	var b Board
	var kinds []string
	kind := func(k string) {
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	say := func(format string, a ...any) {
		t := fmt.Sprintf(format, a...)
		// a full stop on an address would be copied with it
		if i := strings.LastIndexByte(t, ' '); strings.HasPrefix(t[i+1:], "addr") || strings.HasPrefix(t[i+1:], "stake") {
			t = strings.TrimSuffix(t, ".")
		}
		b.Effects = append(b.Effects, t)
	}
	v := f.View

	for _, c := range v.Certificates {
		f.certificate(c, kind, say)
	}
	for _, x := range v.Votes {
		kind("Governance vote")
		say("Votes %s on the governance action %x#%d, as %s.", strings.ToUpper(f.quote(x.Vote)), x.ActionTx[:], x.ActionIx, f.who(x.Voter))
	}
	for _, p := range v.Proposals {
		kind("Governance proposal")
		say("Proposes a governance action (%s) and locks a deposit of %s, which returns to %s.", f.quote(p.ActionKind), Ada(p.Deposit), f.place(p.RewardAccount))
	}
	for _, w := range v.Withdrawals {
		if w.Lovelace == 0 {
			kind("Rewards withdrawal")
			say("Withdraws nothing from the reward account of %s (some scripts ask for that).", f.place(w.Account))
			continue
		}
		kind("Rewards withdrawal")
		say("Takes %s of staking rewards out of the account of %s.", Ada(w.Lovelace), f.place(w.Account))
	}
	for _, m := range v.Mint {
		if m.Quantity < 0 {
			kind("Token burn")
			say("Destroys %s, for good.", f.token(m))
			continue
		}
		kind("Token mint")
		say("Creates %s.", f.token(m))
	}

	from := ""
	if f.Payer != "" {
		from = " from " + f.Payer
	}
	var back uint64
	backs := 0
	var backTokens []string
	for _, o := range v.Outputs {
		if f.Returns != nil && f.Returns(o) {
			back += o.Lovelace
			backs++
			for _, a := range o.Assets {
				backTokens = append(backTokens, f.token(a))
			}
			continue
		}
		kind("Payment")
		what := []string{Ada(o.Lovelace)}
		for _, a := range o.Assets {
			what = append(what, f.token(a))
		}
		say("Sends %s%s to %s.", list(what), from, f.place(o.Address))
	}
	if v.Donation != nil && *v.Donation > 0 {
		kind("Treasury donation")
		say("Gives %s to the Cardano treasury. It does not come back.", Ada(*v.Donation))
	}
	if backs > 0 {
		who := f.Payer
		if who == "" {
			who = "whoever pays"
		}
		t := ""
		if n := len(backTokens); n > 0 && n <= 3 {
			t = " and " + list(backTokens)
		} else if n > 3 {
			t = fmt.Sprintf(" and %d kinds of token", n)
		}
		if f.Me {
			say("%s%s stays with you or comes to you, in wallets of this workspace.", Ada(back), t)
		} else {
			say("Returns the rest to %s: %s%s.", who, Ada(back), t)
		}
	}
	if len(kinds) == 0 {
		kinds = []string{"Transfer to yourself"}
		if backs == 0 {
			kinds = []string{"Transaction with no effect that is known here"}
		}
	}
	b.Title = strings.Join(kinds, " + ")

	b.Cost = "The network fee is " + Ada(v.Fee) + "."
	if v.TotalCollateral != nil {
		b.Cost += " If its script fails, " + Ada(*v.TotalCollateral) + " is lost instead."
	}
	flag := func(on bool, what string) {
		if on && !slices.Contains(b.Unexplained, what) {
			b.Unexplained = append(b.Unexplained, what)
		}
	}
	flag(v.ScriptDataHash != nil, "it runs a script")
	flag(len(v.ReferenceInputs) > 0, "it reads outputs of other transactions")
	flag(v.AuxDataHash != nil, "it carries metadata, which stays public on the chain")
	for _, o := range v.Outputs {
		flag(o.InlineDatum || o.DatumHash != nil, "an output carries data for a script")
		flag(o.ScriptRef, "an output carries a script")
	}
	return b
}

func (f Facts) certificate(c txview.ViewCert, kind func(string), say func(string, ...any)) {
	who := f.who(c.Credential)
	deposit := ""
	if c.Deposit != nil {
		deposit = " and locks a deposit of " + Ada(*c.Deposit)
	}
	known := true
	switch c.Kind {
	case txview.CertStakeRegistration, txview.CertStakeRegDelegation, txview.CertVoteRegDelegation, txview.CertStakeVoteRegDeleg:
		kind("Stake registration")
		if deposit == "" {
			deposit = " and locks the network's deposit"
		}
		say("Registers the stake of %s%s. The deposit returns when it is deregistered.", who, deposit)
	case txview.CertStakeDeregistration:
		kind("Stake deregistration")
		back := "the deposit"
		if c.Deposit != nil {
			back += " of " + Ada(*c.Deposit)
		}
		say("Ends the stake registration of %s: it earns no more rewards, and %s comes back.", who, back)
	case txview.CertStakeDelegation, txview.CertVoteDelegation, txview.CertStakeVoteDelegation: // below
	case txview.CertPoolRetirement:
		kind("Pool retirement")
		at := ""
		if c.Epoch != nil {
			at = fmt.Sprintf(" at epoch %d", *c.Epoch)
		}
		say("Closes %s%s. Its delegators stop earning there, and the pool deposit then returns to its reward account.", f.pool(c.Pool), at)
		return
	case txview.CertPoolRegistration:
		kind("Pool registration")
		if c.PoolReg != nil {
			f.poolRegistration(*c.PoolReg, say)
			return
		}
		say("Registers or changes %s.", f.pool(c.Pool))
		return
	case txview.CertDRepRegistration:
		kind("DRep registration")
		say("Registers %s as a DRep, who votes for others%s.", who, deposit)
	case txview.CertDRepDeregistration:
		kind("DRep retirement")
		back := "the deposit"
		if c.Deposit != nil {
			back += " of " + Ada(*c.Deposit)
		}
		say("Retires the DRep %s: it votes for nobody any more, and %s comes back.", who, back)
	case txview.CertDRepUpdate:
		kind("DRep update")
		say("Changes the public description of the DRep %s.", who)
	case txview.CertCommitteeAuthorize:
		kind("Committee key")
		say("Lets %s vote for the committee member %s.", f.who(c.HotCredential), who)
	case txview.CertCommitteeResign:
		kind("Committee resignation")
		say("Resigns the committee member %s. This cannot be undone.", who)
	default:
		known = false
	}
	if c.HasPool {
		kind("Stake delegation")
		say("Delegates the stake of %s to %s. The money stays where it is.", who, f.pool(c.Pool))
	}
	if c.DRep != "" {
		kind("Vote delegation")
		say("Gives the governance vote of %s to %s.", who, f.vote(c.DRep))
	}
	if !known {
		kind("Certificate")
		say("Carries a certificate that has no plain words here: %s, about %s.", f.quote(c.Kind), who)
	}
}

func (f Facts) poolRegistration(r txview.ViewPoolRegistration, say func(string, ...any)) {
	margin := "0%"
	if r.MarginDen > 0 {
		margin = strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.4f", 100*float64(r.MarginNum)/float64(r.MarginDen)), "0"), ".") + "%"
	}
	say("Registers %s, or changes it when it is registered already. A first registration locks the network's pool deposit.", f.pool(r.Operator))
	say("The pool takes %s of each epoch's rewards and then %s of the rest. Its owners promise to keep %s staked (the pledge).", Ada(r.Cost), margin, Ada(r.Pledge))
	say("The pool's own rewards go to %s.", f.place(r.RewardAccount))
	var owners []string
	for _, o := range r.Owners {
		owners = append(owners, f.who("key:"+hex.EncodeToString(o[:])))
	}
	if len(owners) > 0 {
		n := "owner is"
		if len(owners) > 1 {
			n = "owners are"
		}
		say("Its %s %s.", n, list(owners))
	}
}

func list(s []string) string {
	switch len(s) {
	case 0:
		return "nothing"
	case 1:
		return s[0]
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
)

// alert is one thing a signature gives away: funds, rewards, or control. short is
// its name in the summary block that ends the review; it is empty for what the block
// says in a row of its own (the net, the assets, the inputs, the owners, the pledge), and for a chain that was not read.
type alert struct{ text, short string }

// alertFacts is all that the warnings are worked out from. It has no place for what
// a coordinator says about the request, so nothing it writes can add, remove or
// change a warning.
type alertFacts struct {
	view party.TxView
	// flow is whose money moves; nil when that was not worked out (a witness file).
	flow *party.Flow
	aux  *party.AuxView
	// scripts are the native scripts the transaction carries (a witness file).
	scripts [][]byte
	role    custody.Role
	key     [28]byte
	owned   party.OwnedKeys
	// pools is what this device's own provider says of the pools that the body
	// registers, and source its name.
	pools  map[[28]byte]chain.Reading[chain.PoolInfo]
	source string
}

func factsOf(rv multisig.Review, owned party.OwnedKeys) alertFacts {
	fl := rv.Flow
	return alertFacts{view: rv.View, flow: &fl, aux: rv.Aux, role: rv.Role, key: rv.KeyHash, owned: owned}
}

func (f alertFacts) mine(h [28]byte) bool {
	return h == f.key || f.owned.OwnsStake(h) || f.owned.OwnsPayment(h)
}

// mineText is mine for a credential text; a script is nobody's key.
func (f alertFacts) mineText(cred string) bool {
	i := strings.LastIndexByte(cred, ':')
	if i < 0 || strings.Contains(cred[:i], "script") {
		return false
	}
	b, err := hex.DecodeString(cred[i+1:])
	return err == nil && len(b) == 28 && f.mine([28]byte(b))
}

// readPools asks this device's own provider about each pool the body registers.
func (r *partyRun) readPools(ctx context.Context, f *alertFacts) {
	f.pools = map[[28]byte]chain.Reading[chain.PoolInfo]{}
	for _, c := range f.view.Certificates {
		if c.PoolReg == nil {
			continue
		}
		op := c.PoolReg.Operator
		if r.env.PoolInfos == nil {
			f.pools[op] = chain.Unknown[chain.PoolInfo]("this mode reads no pool from the chain")
			continue
		}
		f.source = string(r.env.PoolInfos.Source())
		rd, err := r.env.PoolInfos.PoolInfo(ctx, chain.PoolID(op))
		if err != nil {
			rd = chain.Unknown[chain.PoolInfo](err.Error())
		}
		f.pools[op] = rd
	}
}

// scriptAlert says which shared wallet a transaction spends from, and what leaves it.
//
// spec: SPO-Xparty-SEC-302
func (f alertFacts) scriptAlert(add func(short, format string, a ...any), raw []byte) {
	s, err := nativescript.Parse(raw)
	if err != nil {
		add("carries a script", "it carries a script that cannot be read here: do not sign unless you know what it guards")
		return
	}
	network := uint8(0)
	if len(f.view.Outputs) > 0 {
		network = f.view.Outputs[0].Network
	}
	addr, err := sharedwallet.AddressOf(s, network)
	if err != nil {
		add("carries a script", "it carries a script whose address cannot be worked out: do not sign unless you know what it guards")
		return
	}
	who := ""
	switch {
	case slices.Contains(s.Keys(), nativescript.KeyHash(f.key)):
		who = "; your key is a member"
	case f.role == custody.RolePayment:
		who = "; your key is NOT a member"
	}
	rule := "a script guards it"
	if s.Kind == nativescript.AtLeast {
		rule = fmt.Sprintf("%d of %d keys sign", s.Required, len(s.Subs))
	}
	add("spends a shared wallet", "it spends the SHARED WALLET %s (%s%s)", addr, rule, who)
	for _, o := range f.view.Outputs {
		if o.Address != string(addr) {
			add("", "%s goes out to %s", adaText(o.Lovelace), escapeUnsafe(o.Address))
		}
	}
}

// reviewAlerts says first what leaves or redirects funds or control, the worst
// first. Every kind of certificate, votes, withdrawals, a donation and the metadata
// that acts on the chain are gone through.
//
// spec: SPO-Xparty-SEC-201
func reviewAlerts(f alertFacts) []alert {
	var out []alert
	add := func(short, format string, a ...any) { out = append(out, alert{fmt.Sprintf(format, a...), short}) }
	if fl := f.flow; fl != nil {
		if fl.NetLovelace > 0 {
			add("", "%s leaves you (net, with the fee)", adaText(uint64(fl.NetLovelace)))
		}
		if n := len(slices.DeleteFunc(slices.Clone(fl.NetAssets), func(a party.NetAsset) bool { return a.Quantity <= 0 })); n > 0 {
			add("", "%d kind(s) of native asset leave you", n)
		}
		if fl.PaymentWitnessElsewhere {
			add("", "it spends payment UTxOs of yours, which this key does not authorise: the payment signature comes from elsewhere")
		}
		if !fl.Checked {
			add("", "whose money it spends was NOT checked: what leaves you may be more than shown")
		}
	} else {
		add("inputs not checked", "whose money it spends is not worked out here: check the inputs yourself if this wallet pays")
	}
	if f.role == custody.RolePoolCold && !slices.ContainsFunc(f.view.Certificates, func(c party.ViewCert) bool { return c.PoolReg != nil }) {
		add("signed by the pool's cold key", "you sign with the COLD KEY of the pool %s: it speaks for the pool in everything below", chain.PoolID(f.key).Bech32())
	}
	for _, raw := range f.scripts {
		f.scriptAlert(add, raw)
	}
	for _, w := range f.view.Withdrawals {
		if h, ok := rewardKeyHash(w.Account); ok && f.mine(h) && w.Lovelace > 0 {
			add("withdraws your rewards", "it withdraws %s from your reward account %s", adaText(w.Lovelace), escapeUnsafe(w.Account))
		}
	}
	if d := f.view.Donation; d != nil {
		add("gives to the treasury", "it gives %s to the treasury of the chain", adaText(*d))
	}
	for _, c := range f.view.Certificates {
		f.certAlerts(add, c)
	}
	for _, v := range f.view.Votes {
		who := "another voter"
		if f.mineText(v.Voter) {
			who = "you"
		}
		add("votes", "it votes %s as %s (%s) on action %x#%d", escapeUnsafe(v.Vote), escapeUnsafe(v.Voter), who, v.ActionTx[:], v.ActionIx)
	}
	if slices.Contains(f.view.RequiredSigners, f.key) {
		add("names your key as a required signer", "it names your key as a required signer: something else in it depends on your signature")
	}
	if f.aux != nil {
		for _, l := range f.aux.Labels {
			switch l.Label {
			case 61284:
				add("registers a voting key", "its metadata registers a key for Catalyst voting (label 61284): read whose key gets the voting power")
			case 867:
				add("registers a Calidus key", "its metadata registers a Calidus key (label 867), which speaks for the pool off the chain")
			}
		}
	}
	return out
}

func (f alertFacts) certAlerts(add func(short, format string, a ...any), c party.ViewCert) {
	mine := f.mineText(c.Credential)
	if mine {
		if c.Kind == party.CertStakeDeregistration {
			add("ends your stake key's registration", "it ENDS the registration of your stake key %s: it earns nothing any more, and its deposit goes where the outputs go", escapeUnsafe(c.Credential))
		}
		if c.HasPool && c.Kind != party.CertPoolRegistration && c.Kind != party.CertPoolRetirement {
			add("delegates your stake", "it delegates all the stake of your key to the pool %s", chain.PoolID(c.Pool).Bech32())
		}
		if c.DRep != "" {
			add("gives away your vote", "it gives the voting power of your stake to %s%s", escapeUnsafe(c.DRep), map[bool]string{true: " (your own key)", false: ""}[f.mineText(c.DRep)])
		}
	}
	switch c.Kind {
	case party.CertPoolRetirement:
		epoch := "an epoch it does not name"
		if c.Epoch != nil {
			epoch = fmt.Sprintf("epoch %d", *c.Epoch)
		}
		add("RETIRES a pool", "it RETIRES the pool %s at %s", chain.PoolID(c.Pool).Bech32(), epoch)
	case party.CertCommitteeAuthorize:
		own := map[bool]string{true: "a key of yours", false: "NOT a key of yours"}[f.mineText(c.HotCredential)]
		add("hands over a committee vote", "it lets %s (%s) vote for the committee member %s", escapeUnsafe(c.HotCredential), own, escapeUnsafe(c.Credential))
	case party.CertCommitteeResign:
		add("resigns from the committee", "it RESIGNS the committee membership of %s, for good", escapeUnsafe(c.Credential))
	case party.CertDRepRegistration, party.CertDRepUpdate:
		if mine {
			add("changes your DRep", "it registers or changes the DRep %s, which is your key", escapeUnsafe(c.Credential))
		}
	case party.CertDRepDeregistration:
		add("ends a DRep", "it ENDS the DRep %s: who delegated to it has no representative", escapeUnsafe(c.Credential))
	}
	if c.PoolReg != nil {
		f.poolAlerts(add, *c.PoolReg)
	}
}

func hashList(hs [][28]byte) string {
	var s []string
	for _, h := range hs {
		s = append(s, hex.EncodeToString(h[:]))
	}
	return strings.Join(s, ", ")
}

func relayText(kind, host, port string) string {
	if port != "" && port != "0" {
		port = ":" + port
	}
	return kind + " " + quoted(host) + port
}

// poolAlerts goes through every field of a pool registration: what is not the
// signer's, and what is not as the chain has it now.
func (f alertFacts) poolAlerts(add func(short, format string, a ...any), r party.ViewPoolRegistration) {
	h, isKey := rewardKeyHash(r.RewardAccount)
	margin := new(big.Rat)
	if r.MarginDen != 0 {
		margin.SetFrac(new(big.Int).SetUint64(r.MarginNum), new(big.Int).SetUint64(r.MarginDen))
	}
	percent := new(big.Rat).Mul(margin, big.NewRat(100, 1)).FloatString(2) + "%"
	switch {
	case f.role == custody.RolePoolCold:
		add("signed by the pool's cold key", "you sign with the COLD KEY of the pool %s: what stands here becomes its registration", chain.PoolID(r.Operator).Bech32())
		if !isKey || !f.mine(h) {
			add("the rewards of all owners go to a key that is not on this computer", "the rewards of all owners go to %s, whose key is not on this computer: compare it with your own reward address. So do the pool's fees, %s an epoch and %s of the rest", escapeUnsafe(r.RewardAccount), adaText(r.Cost), percent)
		}
	case !isKey || !f.mine(h):
		add("ALL OWNERS' REWARDS GO TO AN ADDRESS THAT IS NOT YOURS",
			"the rewards of ALL owners, yours too, go to an address that is not yours: %s. So do the pool's fees, %s an epoch and %s of the rest", escapeUnsafe(r.RewardAccount), adaText(r.Cost), percent)
	}
	var others [][28]byte
	owner := false
	for _, o := range r.Owners {
		if f.mine(o) {
			owner = true
		} else {
			others = append(others, o)
		}
	}
	if f.role == custody.RoleStake && !slices.Contains(r.Owners, f.key) {
		add("your key is no owner", "your key is NOT among the owners of this pool: this registration does not need it")
	}
	if len(others) > 0 {
		what := "are not you"
		if f.role == custody.RolePoolCold {
			what = "have their key elsewhere"
		}
		add("", "%d of the %d owner(s) %s: %s", len(others), len(r.Owners), what, hashList(others))
	}
	if owner && r.Pledge > 0 {
		add("", "the owners promise a pledge of %s together: below it the pool pays nobody", adaText(r.Pledge))
	}
	rd, asked := f.pools[r.Operator]
	now, registered := rd.Get()
	switch {
	case !asked:
		add("", "nothing here was compared with the pool as the chain has it")
		return
	case rd.IsNone():
		return // a first registration: there is nothing to compare with
	case !registered:
		add("", "whether this pool exists already, and what this would change, is not known: %s", safeText(rd.Why()))
		return
	case now.Status == "retired":
		return
	}
	f.changes(func(short, format string, a ...any) {
		add("changes: "+short, "changes the pool as "+safePlain(f.source)+" has it now: "+format, a...)
	}, r, now, margin)
}

func (f alertFacts) changes(add func(short, format string, a ...any), r party.ViewPoolRegistration, now chain.PoolInfo, margin *big.Rat) {
	if now.RewardAddr != r.RewardAccount {
		add("reward address", "the rewards went to %s and will go to %s", orNone(escapeUnsafe(now.RewardAddr)), escapeUnsafe(r.RewardAccount))
	}
	var before, added, gone [][28]byte
	unread := false
	for _, o := range now.Owners {
		h, ok := rewardKeyHash(o)
		unread = unread || !ok
		before = append(before, h)
		if ok && !slices.Contains(r.Owners, h) {
			gone = append(gone, h)
		}
	}
	for _, o := range r.Owners {
		if !slices.Contains(before, o) {
			added = append(added, o)
		}
	}
	for _, h := range gone {
		add("owner removed", "the owner %x%s is REMOVED", h[:], map[bool]string{true: " (YOU)"}[f.mine(h)])
	}
	for _, h := range added {
		add("owner added", "a new owner %x%s", h[:], map[bool]string{true: " (you)", false: " (not yours)"}[f.mine(h)])
	}
	if unread {
		add("owners", "an owner it names could not be read, so the owners were not compared in full")
	}
	num := func(short, what, was string, is uint64) {
		if was != fmt.Sprint(is) {
			w := "unknown"
			if n, ok := new(big.Int).SetString(was, 10); ok && n.IsUint64() {
				w = adaText(n.Uint64())
			}
			add(short, "%s was %s and will be %s", what, w, adaText(is))
		}
	}
	num("pledge", "the pledge", now.Pledge, r.Pledge)
	num("cost", "the fixed cost of an epoch", now.FixedCost, r.Cost)
	// a provider writes the margin as a decimal number, the body as a fraction
	was, ok := new(big.Rat).SetString(now.Margin)
	if d := new(big.Rat); !ok || d.Abs(d.Sub(orZero(was), margin)).Cmp(big.NewRat(1, 1_000_000_000)) > 0 {
		add("margin", "the margin was %s and will be %s (of 1)", orNone(escapeUnsafe(now.Margin)), margin.FloatString(6))
	}
	if v := hex.EncodeToString(r.VRFKeyHash[:]); !strings.EqualFold(now.VRFKeyHash, v) {
		add("block key", "the VRF key was %s and will be %s: a pool whose node has another one makes no blocks", orNone(escapeUnsafe(now.VRFKeyHash)), v)
	}
	var old, new_ []string
	for _, x := range now.Relays {
		for k, h := range x.Members {
			old = append(old, relayText(escapeUnsafe(k), h, escapeUnsafe(x.Port)))
		}
	}
	for _, x := range r.Relays {
		port := ""
		if x.HasPort {
			port = fmt.Sprint(x.Port)
		}
		new_ = append(new_, relayText(x.Kind, x.Host, port))
	}
	slices.Sort(old)
	slices.Sort(new_)
	if !slices.Equal(old, new_) {
		add("relays", "the relays were %s and will be %s", listOrNone(old), listOrNone(new_))
	}
	url, hash := "", ""
	if r.HasMeta {
		url, hash = r.MetaURL, hex.EncodeToString(r.MetaHash[:])
	}
	if now.MetaURL != url || !strings.EqualFold(now.MetaHash, hash) {
		add("metadata", "the metadata was %s %s and will be %s %s", quoted(now.MetaURL), orNone(escapeUnsafe(now.MetaHash)), quoted(url), orNone(hash))
	}
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func orZero(r *big.Rat) *big.Rat {
	if r == nil {
		return new(big.Rat)
	}
	return r
}

// printAlerts writes the warnings, before anything else of the review.
func printAlerts(w io.Writer, as []alert, cols int) {
	printAlertsAs(w, "BEFORE YOU SIGN (worked out from the transaction itself)", as, cols)
}

func printAlertsAs(w io.Writer, head string, as []alert, cols int) {
	if len(as) == 0 {
		return
	}
	fmt.Fprintln(w, head)
	for _, a := range as {
		for _, l := range layout("!! ", "   ", a.text, max(cols, minCols)) {
			fmt.Fprintln(w, l)
		}
	}
	fmt.Fprintln(w)
}

// alertLine names the warnings in the summary block, which has few rows.
func alertLine(as []alert) string {
	var names []string
	for _, a := range as {
		if a.short != "" && !slices.Contains(names, a.short) {
			names = append(names, a.short)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf("%s (in full at the top of the review)", strings.Join(names, "; "))
}

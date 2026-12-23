package cli

import (
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	dgov "github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// What the signer of a witness file is told besides reviewAlerts: a file can carry a
// mint, a governance action and the scripts of a shared wallet, which a request over a
// session cannot. All of it is worked out from the transaction, and nothing is left
// to what the maker of the file says it is.

// highFee is the fee above which the signer is warned: a transaction of the largest
// size pays less without a Plutus script. A transaction built here is held to the
// same limit (txbuild.HighFee, SPO-Xchain-PR-991).
const highFee = uint64(txbuild.HighFee)

// collectionCoordinator is coordinator with the reader of the witness files, for
// opening and sending a collection. The one that asks enrolled parties keeps the
// stricter reader.
//
// spec: SPO-Xparty-PRE-601
func (r *partyRun) collectionCoordinator() (multisig.Coordinator, error) {
	c, err := r.coordinator()
	if err != nil {
		return c, err
	}
	c.Viewer = &poolops.CollectionViewer{TxViewer: r.env.TxViewer, NetworkID: txview.NetworkIDOf(c.NetworkMagic)}
	return c, nil
}

// fileReview is what the warnings of a witness file are worked out from.
type fileReview struct {
	alertFacts
	parts pool.FileParts
}

// credOf takes a Shelley address apart. pay and stake are nil for a part that is
// absent or that this does not read.
type cred struct {
	hash   [28]byte
	script bool
}

func credsOf(address string) (pay, stake *cred) {
	_, b, err := chain.Bech32Decode(address)
	if err != nil || len(b) < 29 {
		return nil, nil
	}
	kind := b[0] >> 4
	switch {
	case kind <= 3 && len(b) == 57:
		return &cred{[28]byte(b[1:29]), kind&1 != 0}, &cred{[28]byte(b[29:57]), kind&2 != 0}
	case kind == 6 || kind == 7:
		return &cred{[28]byte(b[1:29]), kind == 7}, nil
	case kind == 14 || kind == 15:
		return nil, &cred{[28]byte(b[1:29]), kind == 15}
	}
	return nil, nil
}

func (r fileReview) network() uint8 {
	if len(r.view.Outputs) > 0 {
		return r.view.Outputs[0].Network
	}
	return 0
}

// place says whose an address is, for this workspace.
func (r fileReview) place(address string) string {
	for _, w := range r.shared.wallets {
		if a, err := w.wallet.Address(r.network()); err == nil && string(a) == address {
			return "your shared wallet " + safePlain(w.name)
		}
	}
	at := escapeUnsafe(address)
	pay, stake := credsOf(address)
	switch {
	case pay == nil:
		return at
	case pay.script:
		for _, w := range r.shared.wallets {
			if w.wallet.ScriptHash() == pay.hash {
				return at + ", which your shared wallet " + safePlain(w.name) + " can spend from but whose STAKE PART IS NOT ITS OWN: somebody else gets the rewards and the votes"
			}
		}
		if _, ok := r.parts.PolicyScript(pay.hash); ok {
			return at + ", an address of a script in this file"
		}
	case !r.mine(pay.hash):
	case stake == nil || !stake.script && r.mine(stake.hash):
		return at + " (yours)"
	default:
		return at + ", your payment key but a STAKE PART THAT IS NOT YOURS: somebody else may get the rewards and the votes"
	}
	return at + " (no key of yours is known for it here)"
}

func ruleText(s nativescript.Script) string {
	switch s.Kind {
	case nativescript.AtLeast:
		return fmt.Sprintf("%d of %d sign", s.Required, len(s.Subs))
	case nativescript.Sig:
		return "one key signs"
	case nativescript.All:
		return fmt.Sprintf("all of %d conditions", len(s.Subs))
	case nativescript.Any:
		return fmt.Sprintf("one of %d conditions", len(s.Subs))
	}
	return "only a time limit, NO KEY"
}

func (r fileReview) hasKey(s nativescript.Script) bool {
	return slices.ContainsFunc(s.Keys(), func(k nativescript.KeyHash) bool { return r.mine([28]byte(k)) })
}

func (r fileReview) minted(policy [28]byte) bool {
	return slices.ContainsFunc(r.view.Mint, func(a txview.ViewAsset) bool { return a.Policy == policy })
}

// stakes reports whether the stake credential of a script does something here.
func (r fileReview) stakes(h [28]byte) bool {
	text := "script:" + hex.EncodeToString(h[:])
	return slices.ContainsFunc(r.view.Certificates, func(c txview.ViewCert) bool { return c.Credential == text }) ||
		slices.ContainsFunc(r.view.Withdrawals, func(w txview.ViewWithdrawal) bool {
			_, st := credsOf(w.Account)
			return st != nil && st.script && st.hash == h
		})
}

// plain reports whether every script is what reviewAlerts takes it for: the script of
// an address without a stake part, that is spent from and nothing else.
func (r fileReview) plain() bool {
	for _, raw := range r.scripts {
		h := nativescript.Hash(0, raw)
		if r.minted(h) || r.stakes(h) ||
			slices.ContainsFunc(r.shared.wallets, func(w ownShared) bool { return w.wallet.Staked && w.wallet.ScriptHash() == h }) ||
			slices.ContainsFunc(r.view.Outputs, func(o txview.ViewOutput) bool {
				p, st := credsOf(o.Address)
				return p != nil && p.script && p.hash == h && st != nil
			}) {
			return false
		}
	}
	return true
}

// alerts is the whole BEFORE YOU SIGN block of a witness file, the worst first.
//
// spec: SPO-Xparty-SEC-601, SPO-Xparty-SEC-603, SPO-Xparty-SEC-864
func (r fileReview) alerts() []alert {
	var out []alert
	add := func(short, format string, a ...any) { out = append(out, alert{fmt.Sprintf(format, a...), short}) }
	r.roleAlert(add)
	f := r.alertFacts
	if !r.plain() {
		// said here, with what each script does; reviewAlerts would say it again
		f.scripts, f.shared = nil, ownScripts{}
		r.whatScriptsDo(add)
	}
	r.mintAlerts(add)
	r.proposalAlerts(add)
	r.certAlerts(add)
	for _, w := range r.view.Withdrawals {
		_, st := credsOf(w.Account)
		switch {
		case st == nil || !st.script && r.mine(st.hash): // reviewAlerts says it
		case st.script && r.ownName(st.hash) != "":
			add("withdraws the rewards of a shared wallet", "it withdraws %s of rewards of your shared wallet %s", adaText(w.Lovelace), r.ownName(st.hash))
		default:
			add("withdraws rewards", "it withdraws %s from %s, no reward account of yours", adaText(w.Lovelace), escapeUnsafe(w.Account))
		}
	}
	out = append(out, reviewAlerts(f)...)
	if len(f.scriptAlerts()) == 0 {
		// scriptAlerts ends with the outputs and the fee when it says anything
		for _, o := range r.view.Outputs {
			add("", "%s goes to %s", outputText(o), r.place(o.Address))
		}
		add("", "the fee is %s", adaText(r.view.Fee))
	}
	// reviewAlerts says a high fee, for a witness file as for a request of a session
	return out
}

func (r fileReview) ownName(h [28]byte) string {
	for _, staked := range []bool{true, false} {
		for _, w := range r.shared.wallets {
			if w.wallet.Staked == staked && w.wallet.ScriptHash() == h {
				return safePlain(w.name)
			}
		}
	}
	return ""
}

func (r fileReview) roleAlert(add func(short, format string, a ...any)) {
	switch r.role {
	case custody.RoleDRep:
		add("signed by your DRep key", "you sign with the DREP KEY %x: it speaks for everybody who delegated their vote to it", r.key[:])
	case custody.RoleCommitteeCold:
		add("signed by a committee cold key", "you sign with the COMMITTEE COLD KEY %x: it decides who votes for the member, and whether there is one", r.key[:])
	case custody.RoleCommitteeHot:
		add("signed by a committee hot key", "you sign with the COMMITTEE HOT KEY %x: it votes for the member", r.key[:])
	case custody.RolePolicy:
		add("signed by your policy key", "you sign with the POLICY KEY %x: with it tokens are made and destroyed", r.key[:])
	}
}

// whatScriptsDo says what each script is there for, when one of them is not simply the
// script of the address that is spent from.
func (r fileReview) whatScriptsDo(add func(short, format string, a ...any)) {
	carried := map[[28]byte]bool{}
	for _, raw := range r.scripts {
		h := nativescript.Hash(0, raw)
		if carried[h] {
			continue
		}
		carried[h] = true
		s, err := nativescript.Parse(raw)
		if err != nil {
			add("carries a script", "it carries a script that cannot be read here: do not sign unless you know what it guards")
			continue
		}
		who := "no key of yours is a member"
		if r.hasKey(s) {
			who = "a key of yours is a member"
		}
		name := r.ownName(h)
		at, _ := sharedwallet.AddressOf(s, r.network())
		staked, _ := sharedwallet.StakedAddressOf(s, r.network())
		if name == "" && r.minted(h) && !r.stakes(h) {
			// the policy of a mint: mintAlerts. The ledger asks for a script once, so a
			// signature for the mint also spends what is at the script's address: a mint
			// must not hide that a wallet of the signer, not recorded here, is emptied.
			if r.hasKey(s) {
				add("a policy that is also an address", "the script of a policy OF YOURS is also the script of %s or %s: if the transaction spends money from there, your signature allows that too", at, staked)
			}
			continue
		}
		switch {
		case name != "":
			add("spends a shared wallet", "it carries the script of your SHARED WALLET %s, to spend from it or to act for it (%s; %s)", name, ruleText(s), who)
		case r.shared.read:
			add("a script that is NOT of your wallets", "it carries the script of %s or %s (%s; %s), which is NOT a shared wallet of this workspace. Whoever made the file chose the script", at, staked, ruleText(s), who)
		default:
			add("a script that was not compared", "it carries the script of %s or %s (%s; %s). Whether that is a shared wallet of yours was not looked up here", at, staked, ruleText(s), who)
		}
	}
	if r.role != custody.RolePayment {
		return
	}
	for _, w := range r.shared.wallets {
		if !carried[w.wallet.ScriptHash()] && isMember(w.wallet, r.key) {
			add("may spend your shared wallet", "your key is a member of your shared wallet %s, and the file does not carry its script. If it spends from that wallet, the file hides it", safePlain(w.name))
		}
	}
}

func (r fileReview) mintAlerts(add func(short, format string, a ...any)) {
	for _, a := range r.view.Mint {
		what := assetText(chain.AssetID{Policy: a.Policy, Name: a.Name})
		whose, rule := "whose script is not here", ""
		if s, ok := r.parts.PolicyScript(a.Policy); ok {
			rule = "; " + ruleText(s)
			whose = "of somebody else"
			if r.hasKey(s) {
				whose = "OF YOURS"
			}
		}
		if a.Quantity < 0 {
			add("destroys tokens", "it BURNS %d %s, under a policy %s%s", -a.Quantity, what, whose, rule)
			continue
		}
		add("makes tokens", "it MINTS %d %s, under a policy %s%s", a.Quantity, what, whose, rule)
	}
}

func (r fileReview) accountText(account string) string {
	_, st := credsOf(account)
	switch {
	case st != nil && !st.script && r.mine(st.hash):
		return escapeUnsafe(account) + " (yours)"
	case st != nil && st.script && r.ownName(st.hash) != "":
		return escapeUnsafe(account) + " (your shared wallet " + r.ownName(st.hash) + ")"
	}
	return escapeUnsafe(account) + " (NO account of yours)"
}

func (r fileReview) proposalAlerts(add func(short, format string, a ...any)) {
	for i, a := range r.parts.Actions {
		add("proposes a governance action", "proposal %d of %d asks for: %s. Its deposit of %s returns to %s", i+1, len(r.parts.Actions), strings.ToUpper(string(a.Kind)),
			adaText(uint64(a.Deposit)), r.accountText(string(a.Return)))
		for _, w := range a.Withdrawals {
			add("asks for treasury money", "proposal %d takes %s from the treasury to %s", i+1, adaText(uint64(w.Amount)), r.accountText(string(w.Account)))
		}
	}
	if v := r.view; v.TotalCollateral != nil {
		add("puts money at stake", "if the constitution's script fails on the chain, %s is lost", adaText(*v.TotalCollateral))
		if v.CollateralReturn != nil {
			add("", "and then %s of the money set aside goes to %s. How much is set aside is not worked out here", outputText(*v.CollateralReturn), r.place(v.CollateralReturn.Address))
		}
	}
}

// certAlerts says what reviewAlerts leaves out: the deposits, and the certificates
// about a credential that is not a key of the signer.
func (r fileReview) certAlerts(add func(short, format string, a ...any)) {
	for _, c := range r.view.Certificates {
		if c.Kind == txview.CertPoolRegistration || c.Kind == txview.CertPoolRetirement {
			continue // reviewAlerts goes through them
		}
		whose, shared := "NOT yours", false
		if r.mineText(c.Credential) {
			whose = "yours"
		} else if t, ok := strings.CutPrefix(c.Credential, "script:"); ok {
			whose = "a script"
			if b, err := hex.DecodeString(t); err == nil && len(b) == 28 {
				if n := r.ownName([28]byte(b)); n != "" {
					whose, shared = "your shared wallet "+n, true
				}
			}
		}
		of := escapeUnsafe(c.Credential) + " (" + whose + ")"
		if c.Deposit != nil {
			switch c.Kind {
			case txview.CertStakeDeregistration, txview.CertDRepDeregistration:
				add("", "it takes back the deposit of %s for %s: it goes where the outputs go", adaText(*c.Deposit), of)
			default:
				add("pays a deposit", "it pays a deposit of %s to register %s", adaText(*c.Deposit), of)
			}
		}
		if whose == "yours" {
			continue
		}
		short := map[bool]string{true: "of a shared wallet", false: "of somebody else"}[shared]
		if c.Kind == txview.CertStakeDeregistration {
			add("ends a stake registration "+short, "it ENDS the stake registration of %s", of)
		}
		if c.Kind == txview.CertStakeRegistration && c.Deposit == nil {
			add("registers a stake address "+short, "it registers the stake of %s, and pays a deposit that the certificate does not state", of)
		}
		if c.HasPool {
			add("delegates the stake "+short, "it delegates the stake of %s to the pool %s", of, chain.PoolID(c.Pool).Bech32())
		}
		if c.DRep != "" {
			add("gives the vote "+short, "it gives the voting power of %s to %s", of, escapeUnsafe(c.DRep))
		}
		if c.Kind == txview.CertDRepRegistration || c.Kind == txview.CertDRepUpdate {
			add("a DRep that is not yours", "it registers or changes the DRep %s", of)
		}
	}
}

// printFileParts writes what printTxView has no section for.
func printFileParts(w io.Writer, v txview.TxView, p pool.FileParts) {
	n := 0
	line := func(format string, a ...any) { n++; fmt.Fprintf(w, "  "+format+"\n", a...) }
	for i, a := range p.Actions {
		for j, l := range actionLines(a, nil) {
			if j == 0 {
				l = fmt.Sprintf("proposal %d   %s", i+1, l)
			} else {
				l = "  " + l
			}
			line("%s", shown(l))
		}
		if a.Kind == dgov.NewConstitution {
			if a.Guardrails != nil {
				line("  its guardrails script will be %x", a.Guardrails[:])
			} else {
				line("  it will have NO guardrails script")
			}
		}
	}
	for _, in := range v.CollateralInputs {
		line("collateral   %x#%d", in.TxID[:], in.Index)
	}
	if v.TotalCollateral != nil {
		line("  at stake     %s", lovelaceText(chainLovelace(*v.TotalCollateral)))
	}
	if o := v.CollateralReturn; o != nil {
		line("  the rest to  %s  %s", o.Address, lovelaceText(chainLovelace(o.Lovelace)))
	}
	for _, h := range p.Plutus.Scripts {
		line("runs script  %x (the guardrails of the constitution that the proposal names)", h[:])
	}
	if v.ScriptDataHash != nil {
		line("script data  hash %x (not worked out again here: a wrong one only makes the chain refuse the transaction)", v.ScriptDataHash[:])
	}
	for _, raw := range p.Scripts {
		if s, err := nativescript.Parse(raw); err == nil {
			line("script       %x (%s)", nativescript.Hash(0, raw), ruleText(s))
		}
	}
	if n > 0 {
		fmt.Fprintln(w)
	}
}

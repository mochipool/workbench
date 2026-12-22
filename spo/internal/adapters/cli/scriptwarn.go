package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A signature covers the body of a transaction, and the scripts are beside the body:
// whoever hands over a witness file chooses them. A file that carries the script of
// another address than the one it spends from would have that address shown as the
// shared wallet, and money that goes there as money that stays. So the scripts are
// compared with the shared wallets this workspace holds.

// ownShared is a shared wallet of this workspace.
type ownShared struct {
	name   string
	wallet sharedwallet.Wallet
}

// ownScripts are the shared wallets of this workspace; read is false when they
// could not be read or were not looked for.
type ownScripts struct {
	read    bool
	wallets []ownShared
}

// loadOwnScripts reads the shared wallets. One that cannot be read leaves read false:
// "not known here" must not come from a failure.
func loadOwnScripts(ctx context.Context, store ports.NamedStore) ownScripts {
	lister, ok := store.(ports.SourceLister)
	if !ok {
		return ownScripts{}
	}
	listing, err := lister.List(ctx)
	if err != nil {
		return ownScripts{}
	}
	out := ownScripts{read: true}
	for _, e := range listing.Entries {
		if e.Ref.Kind != ports.SharedWallet {
			continue
		}
		w, _, err := wallet.SharedWallets{Store: store}.Get(ctx, e.Ref.Name)
		if err != nil {
			out.read = false
			continue
		}
		out.wallets = append(out.wallets, ownShared{e.Ref.Name, w})
	}
	return out
}

// scriptAlerts says whose script each one in the file is, and with any script where
// everything goes: each output with what it carries, and the fee. Only a script of a
// shared wallet of this workspace is called one.
//
// spec: SPO-Xparty-SEC-302, SPO-Xparty-SEC-303
func (f alertFacts) scriptAlerts() []alert {
	var out []alert
	add := func(short, format string, a ...any) { out = append(out, alert{fmt.Sprintf(format, a...), short}) }
	network := uint8(0)
	if len(f.view.Outputs) > 0 {
		network = f.view.Outputs[0].Network
	}
	names := map[string]string{} // address of an own wallet -> its name
	for _, w := range f.shared.wallets {
		if a, err := w.wallet.Address(network); err == nil {
			names[string(a)] = w.name
		}
	}
	carried := map[string]bool{}
	for _, raw := range f.scripts {
		s, err := nativescript.Parse(raw)
		if err != nil {
			add("carries a script", "it carries a script that cannot be read here: do not sign unless you know what it guards")
			continue
		}
		addr, err := sharedwallet.AddressOf(s, network)
		if err != nil {
			add("carries a script", "it carries a script whose address cannot be worked out: do not sign unless you know what it guards")
			continue
		}
		at := string(addr)
		if carried[at] {
			continue
		}
		carried[at] = true
		const beside = "Whoever made the file chose the script, and your signature does not cover it. If a shared wallet of yours is what is spent, what goes to this address LEAVES it"
		switch name, mine := names[at]; {
		case mine:
			add("carries the script of your shared wallet", "it carries the script of your SHARED WALLET %s, %s (%s)", safePlain(name), at, f.ruleText(s))
		case f.shared.read:
			add("a script that is NOT of your wallets", "it carries the script of %s, which is NOT a wallet of this workspace (%s). %s", at, f.ruleText(s), beside)
		default:
			add("a script that was not compared", "it carries the script of %s (%s). Whether that is a wallet of yours was not looked up here. %s", at, f.ruleText(s), beside)
		}
	}
	if f.role == custody.RolePayment {
		for _, w := range f.shared.wallets {
			a, err := w.wallet.Address(network)
			here := slices.ContainsFunc(f.scripts, func(raw []byte) bool { return nativescript.Hash(0, raw) == w.wallet.ScriptHash() })
			if err == nil && !carried[string(a)] && !here && isMember(w.wallet, f.key) {
				add("may spend your shared wallet", "your key is a member of your shared wallet %s, and the file does not carry its script. If it spends from that wallet, the file hides it", safePlain(w.name))
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	for _, o := range f.view.Outputs {
		name, mine := names[o.Address]
		switch {
		case mine:
			add("", "%s goes to your shared wallet %s", outputText(o), safePlain(name))
		case carried[o.Address] && f.shared.read:
			add("pays a script that is NOT yours", "%s goes out to %s, the script that is NOT a wallet of this workspace", outputText(o), o.Address)
		case carried[o.Address]:
			add("", "%s goes to %s, the address of that script", outputText(o), o.Address)
		default:
			add("", "%s goes out to %s", outputText(o), escapeUnsafe(o.Address))
		}
	}
	add("", "the fee is %s, and what it spends pays it", adaText(f.view.Fee))
	return out
}

// ruleText is how a script opens, and whether the signer's key is in it.
func (f alertFacts) ruleText(s nativescript.Script) string {
	rule := "a script guards it"
	if s.Kind == nativescript.AtLeast {
		rule = fmt.Sprintf("%d of %d keys sign", s.Required, len(s.Subs))
	}
	switch {
	case slices.Contains(s.Keys(), nativescript.KeyHash(f.key)):
		rule += "; your key is a member"
	case f.role == custody.RolePayment:
		rule += "; your key is NOT a member"
	}
	return rule
}

// alertAssets is how many tokens of one output a warning names; the output itself,
// in the review below it, has them all.
const alertAssets = 3

// outputText is what an output carries.
func outputText(o party.ViewOutput) string {
	n := len(o.Assets)
	if n == 0 {
		return adaText(o.Lovelace)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s and %d %s of native asset (", adaText(o.Lovelace), n, plural(n, "kind", "kinds"))
	for i, a := range o.Assets[:min(n, alertAssets)] {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d %x.%x", a.Quantity, a.Policy[:], a.Name)
	}
	if n > alertAssets {
		fmt.Fprintf(&b, ", and %d more", n-alertAssets)
	}
	b.WriteString(")")
	return b.String()
}

func isMember(w sharedwallet.Wallet, key [28]byte) bool {
	for _, m := range w.Members {
		if m.Hash() == txbuild.KeyHash(key) {
			return true
		}
	}
	return false
}

package cli

import (
	"context"
	"fmt"
	"slices"

	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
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

// scriptAlerts is what reviewAlerts cannot say, because it has only the file: whether
// each script is one of this workspace, what goes to its address, what goes along with
// the ADA that leaves, and the fee.
//
// spec: SPO-Xparty-SEC-303
func (own ownScripts) scriptAlerts(f alertFacts) []alert {
	var out []alert
	add := func(short, format string, a ...any) { out = append(out, alert{fmt.Sprintf(format, a...), short}) }
	network := uint8(0)
	if len(f.view.Outputs) > 0 {
		network = f.view.Outputs[0].Network
	}
	names := map[string]string{} // address of an own wallet -> its name
	for _, w := range own.wallets {
		if a, err := w.wallet.Address(network); err == nil {
			names[string(a)] = w.name
		}
	}
	carried := map[string]bool{}
	for _, raw := range f.scripts {
		s, err := nativescript.Parse(raw)
		if err != nil {
			continue // reviewAlerts says so
		}
		at, err := sharedwallet.AddressOf(s, network)
		if err != nil || carried[string(at)] {
			continue
		}
		carried[string(at)] = true
		const beside = "Whoever made the file chose the script, and your signature does not cover it. If a shared wallet of yours is what is spent, what goes to this address LEAVES it"
		switch name, mine := names[string(at)]; {
		case mine:
			add("", "%s is your shared wallet %s", at, safePlain(name))
		case own.read:
			add("a script that is NOT of your wallets", "%s is NOT a shared wallet of this workspace. %s", at, beside)
		default:
			add("a script that was not compared", "whether %s is a shared wallet of yours was not looked up here. %s", at, beside)
		}
	}
	if f.role == custody.RolePayment {
		for _, w := range own.wallets {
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
		what := adaText(o.Lovelace)
		if n := len(o.Assets); n > 0 {
			what += fmt.Sprintf(" and %d %s of native asset", n, plural(n, "kind", "kinds"))
		}
		name, mine := names[o.Address]
		switch {
		case mine:
			add("", "%s goes to your shared wallet %s", what, safePlain(name))
		case carried[o.Address]:
			add("", "%s goes to %s, the address of that script", what, o.Address)
		case len(o.Assets) > 0 || len(carried) == 0:
			add("", "%s goes to %s", what, escapeUnsafe(o.Address))
		}
	}
	add("", "the fee is %s, and what it spends pays it", adaText(f.view.Fee))
	return out
}

func isMember(w sharedwallet.Wallet, key [28]byte) bool {
	for _, m := range w.Members {
		if m.Hash() == txbuild.KeyHash(key) {
			return true
		}
	}
	return false
}

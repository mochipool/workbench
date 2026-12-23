package cli

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"slices"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// A body names what it spends by reference only, so a witness file cannot show whose
// money it is, and the script beside it is the word of whoever made the file. This
// device's own provider says at which address each input is.

// spentAt is what the inputs hold at one payment credential.
type spentAt struct {
	address  string // of the first input there
	cred     [28]byte
	kind     credKind
	lovelace uint64
	assets   bool
}

type credKind int

const (
	credUnread credKind = iota
	credKey
	credScript
)

// spentInputs is what the provider says of the inputs. why is not empty when at least
// one of them was not resolved.
type spentInputs struct {
	source string
	at     []spentAt
	why    string
	// shared and scripts are what the inputs are compared with. They are here and not
	// taken from alertFacts, which a fileReview empties of them when it speaks of the
	// scripts itself.
	shared  ownScripts
	scripts [][]byte
}

// walletAt names the shared wallet of this workspace that a script address belongs
// to: the one with that very address first, for two wallets can have one script.
func (sp spentInputs) walletAt(s spentAt) (string, bool) {
	name, found := "", false
	for _, w := range sp.shared.wallets {
		if w.wallet.ScriptHash() != s.cred {
			continue
		}
		for _, network := range []uint8{0, 1} {
			if a, err := w.wallet.Address(network); err == nil && string(a) == s.address {
				return w.name, true
			}
		}
		name, found = w.name, true
	}
	return name, found
}

// readSpent resolves the inputs of a body; without a provider of its own (offline, or
// a mode that has none) it says so, and never takes silence for "not yours".
func readSpent(ctx context.Context, own chainport.UtxoResolver, inputs []txview.ViewInput) spentInputs {
	if own == nil {
		return spentInputs{why: "no chain provider of your own was asked"}
	}
	out := spentInputs{source: string(own.Source())}
	var refs []chain.OutRef
	for _, in := range inputs {
		if ref := (chain.OutRef{TxID: chain.TxID(in.TxID), Index: in.Index}); !slices.Contains(refs, ref) {
			refs = append(refs, ref)
		}
	}
	got, err := own.ResolveUtxos(ctx, refs)
	if err != nil {
		out.why = err.Error()
		return out
	}
	for _, ref := range refs {
		reading := got[ref]
		u, ok := reading.Get()
		if !ok {
			if out.why == "" {
				out.why = fmt.Sprintf("input %s: %s", ref, reading.Why())
				if reading.IsNone() {
					out.why = fmt.Sprintf("input %s does not exist or is spent", ref)
				}
			}
			continue
		}
		s := spentAt{address: string(u.Address), lovelace: uint64(u.Lovelace), assets: len(u.Assets) > 0}
		s.cred, s.kind = paymentCred(s.address)
		i := slices.IndexFunc(out.at, func(x spentAt) bool {
			return x.kind == s.kind && x.cred == s.cred && (s.kind != credUnread || x.address == s.address)
		})
		if i < 0 {
			out.at = append(out.at, s)
			continue
		}
		sum, carry := bits.Add64(out.at[i].lovelace, s.lovelace, 0)
		if carry != 0 {
			sum = math.MaxUint64
		}
		out.at[i].lovelace, out.at[i].assets = sum, out.at[i].assets || s.assets
	}
	return out
}

// paymentCred is who can spend from an address. The stake part is left out on purpose:
// the script of a shared wallet opens every address that has it as payment part.
func paymentCred(addr string) (h [28]byte, kind credKind) {
	_, b, err := chain.Bech32Decode(addr)
	if err != nil || len(b) < 29 || b[0]>>4 > 7 {
		return h, credUnread
	}
	kind = credKey
	if b[0]>>4&1 == 1 {
		kind = credScript
	}
	return [28]byte(b[1:29]), kind
}

// alertSpent is how many addresses that are not the signer's a warning names.
const alertSpent = 3

// spentAlerts says whose money the body spends. Only an input at the address of a
// shared wallet of this workspace makes that wallet what is spent.
//
// spec: SPO-Xparty-SEC-862
func (f alertFacts) spentAlerts() []alert {
	var out, others []alert
	mk := func(short, format string, a ...any) alert { return alert{fmt.Sprintf(format, a...), short} }
	sp := f.spent
	seen := map[[28]byte]bool{}
	for _, s := range sp.at {
		amount := adaText(s.lovelace)
		if s.assets {
			amount += " and native assets"
		}
		name, shared := sp.walletAt(s)
		switch {
		case s.kind == credScript && shared:
			seen[s.cred] = true
			out = append(out, mk("SPENDS your shared wallet", "it SPENDS %s of your SHARED WALLET %s, %s (as %s says)", amount, safePlain(name), escapeUnsafe(s.address), sp.source))
		case s.kind == credKey && (s.cred == f.key || f.owned.OwnsPayment(s.cred)):
			out = append(out, mk("SPENDS your own money", "it SPENDS %s of YOUR OWN, at %s (as %s says)", amount, escapeUnsafe(s.address), sp.source))
		default:
			who := "no payment key or shared wallet of this workspace"
			if s.kind == credUnread {
				who = "an address that cannot be read here"
			} else if s.kind == credScript && !sp.shared.read {
				who = "a script; your shared wallets could not all be read, so it was not compared with them"
			}
			others = append(others, mk("", "it spends %s at %s: %s (as %s says)", amount, escapeUnsafe(s.address), who, sp.source))
		}
	}
	n := len(others)
	out = append(out, others[:min(n, alertSpent)]...)
	if n > alertSpent {
		out = append(out, mk("", "and it spends at %d more addresses that are not yours", n-alertSpent))
	}
	if sp.why != "" {
		return append(out, mk("inputs NOT resolved", "whose money it spends was NOT resolved in full (%s): it may spend more of yours than is said here. Check the inputs yourself if this wallet pays", escapeUnsafe(sp.why)))
	}
	for _, raw := range sp.scripts {
		s, err := nativescript.Parse(raw)
		if err != nil {
			continue
		}
		h := nativescript.Hash(0, s.Encode())
		if name, mine := sp.walletAt(spentAt{cred: h}); mine && !seen[h] {
			seen[h] = true
			out = append(out, mk("does NOT spend the wallet it names", "it carries the script of your shared wallet %s, but NONE of its inputs is there (as %s says)", safePlain(name), sp.source))
		}
	}
	return out
}

package cli

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/handles"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/effect"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// The board is what a person reads before the question: in plain words what the
// transaction does (package effect, from the bytes that are signed), what it costs,
// and at its foot who has to sign and who has.

// nameBook names addresses and keys from what this workspace holds: its own names,
// the wallets that peers have proven and, asked last, the ADA Handles at an address.
type nameBook struct {
	places map[string]string   // an address, whole
	keys   map[[28]byte]string // a key hash
	pools  map[[28]byte]string
	// typed is the name the operator gave for an address, which was resolved and
	// checked by the command itself.
	typed map[string]string
	look  func(address string) string
	seen  map[string]string
}

// maxHandleLooks bounds the addresses of one transaction that a provider is asked
// about, and handleWait how long that may take in all.
const (
	maxHandleLooks = 4
	handleWait     = 8 * time.Second
)

// loadNames reads the names. What cannot be read has no name: a name is a help, and
// the address stands beside it always.
func loadNames(ctx context.Context, store ports.NamedStore, env *Env) *nameBook {
	b := &nameBook{places: map[string]string{}, keys: map[[28]byte]string{}, pools: map[[28]byte]string{}, typed: map[string]string{}, seen: map[string]string{}}
	b.look = handleLook(ctx, env)
	lister, ok := store.(ports.SourceLister)
	if store == nil || !ok {
		return b
	}
	for _, w := range loadOwnScripts(ctx, store).wallets {
		for _, id := range []uint8{0, 1} {
			if a, err := w.wallet.Address(id); err == nil {
				b.places[string(a)] = safePlain(w.name) + " (your shared wallet)"
			}
		}
	}
	listing, err := lister.List(ctx)
	if err != nil {
		return b
	}
	what := map[ports.Kind]string{ports.StakingVKey: "stake key ", ports.AddrVKey: "payment key ", ports.NodeVKey: "", ports.DRepVKey: "DRep key ",
		ports.CCColdVKey: "committee cold key ", ports.CCHotVKey: "committee hot key "}
	_ = store.View(ctx, func(r ports.NamedReader) error {
		if env != nil && env.Party != nil && env.Party.Registry != nil {
			if reg, err := env.Party.Registry.List(r); err == nil {
				for _, p := range reg {
					if p.Proof != nil && p.Proof.Unverified == "" && p.State == party.StateActive && p.Name != "" {
						b.keys[[28]byte(p.Proof.WalletKey)] = safePlain(p.Name) + " (their proven wallet)"
					}
				}
			}
		}
		for _, e := range listing.Entries {
			name := safePlain(strings.TrimSuffix(e.Ref.Name, ".payment"))
			switch e.Ref.Kind {
			case ports.AddrFile, ports.StakingAddr:
				raw, err := r.Get(e.Ref)
				if err != nil {
					continue
				}
				key := map[ports.Kind]ports.Kind{ports.AddrFile: ports.AddrVKey, ports.StakingAddr: ports.StakingVKey}[e.Ref.Kind]
				text := name + " (a name in your address list)"
				if hasArtefact(r, ports.NamedRef{Name: e.Ref.Name, Kind: key}) {
					text = name + " (a wallet of this workspace)"
				}
				if at := strings.TrimSpace(string(raw)); b.places[at] == "" {
					b.places[at] = text
				}
				continue
			}
			prefix, ok := what[e.Ref.Kind]
			if !ok {
				continue
			}
			raw, err := r.Get(e.Ref)
			if err != nil {
				continue
			}
			env, err := keyfile.ParseEnvelope(raw)
			if err != nil {
				continue
			}
			k, err := env.Key32()
			if err != nil {
				continue
			}
			h := [28]byte(txbuild.HashKey(k))
			if e.Ref.Kind == ports.NodeVKey {
				b.pools[h] = "the pool " + name
				continue
			}
			b.keys[h] = "your " + prefix + name
		}
		return nil
	})
	return b
}

// handleLook asks for the ADA Handles at an address. Whoever holds a handle can send
// it to any address, so it is said as what the chain shows and never as who that is.
func handleLook(ctx context.Context, env *Env) func(string) string {
	if env == nil || isNil(env.Utxos) || env.HandlePolicy == ([28]byte{}) || isNil(env.Submitter) { // offline there is nobody to ask
		return nil
	}
	l := handles.Labeller{Policy: env.HandlePolicy, Utxos: env.Utxos}
	left, until := maxHandleLooks, time.Time{}
	return func(address string) string {
		if left == 0 {
			return ""
		}
		left--
		if until.IsZero() {
			until = time.Now().Add(handleWait)
		}
		ctx, stop := context.WithDeadline(ctx, until)
		defer stop()
		names, ok := l.At(ctx, chain.Address(address)).Reading.Get()
		if !ok || len(names) == 0 {
			return ""
		}
		more := ""
		if len(names) > 3 {
			names, more = names[:3], " and others"
		}
		for i := range names {
			names[i] = shown(names[i])
		}
		return "the holder of the ADA Handle " + strings.Join(names, ", ") + more + " (by the chain; it does not prove who that is)"
	}
}

func (b *nameBook) place(address string) string {
	if n := b.typed[address]; n != "" {
		return n
	}
	if n := b.places[address]; n != "" {
		return n
	}
	pay, stake := credsOf(address)
	if pay != nil && !pay.script {
		if n := b.keys[pay.hash]; n != "" {
			if stake != nil && (stake.script || !strings.HasPrefix(b.keys[stake.hash], "your ")) && strings.HasPrefix(n, "your ") {
				n += ", with a STAKE PART THAT IS NOT YOURS"
			}
			return n
		}
	}
	if pay == nil && stake != nil && !stake.script { // a reward account
		return b.keys[stake.hash]
	}
	if b.look == nil || pay == nil {
		return ""
	}
	n, ok := b.seen[address]
	if !ok {
		n = b.look(address)
		b.seen[address] = n
	}
	return n
}

// key names a credential text. A script is never a key, whatever its hash is.
func (b *nameBook) key(credential string) string {
	kind, id, ok := strings.Cut(credential, ":")
	if !ok || strings.Contains(kind, "script") {
		return ""
	}
	h, err := hex.DecodeString(id)
	if err != nil || len(h) != 28 {
		return ""
	}
	if kind == "pool" {
		return b.pools[[28]byte(h)]
	}
	return b.keys[[28]byte(h)]
}

// tokenWords is an amount of a token in the unit people use, when the registry has
// one, with the policy that identifies it.
func tokenWords(c *tokenClaims) func(txview.ViewAsset) string {
	return func(a txview.ViewAsset) string {
		q, neg := magnitude(a.Quantity)
		id := chain.AssetID{Policy: a.Policy, Name: a.Name}
		return c.plain(id, q, neg)
	}
}

// board is a transaction ready to be shown.
type board struct {
	effect.Board
	sigs effect.Signatures
}

func (b *nameBook) describe(ctx context.Context, v txview.TxView, payer string, returns func(txview.ViewOutput) bool) board {
	return board{Board: effect.Describe(effect.Facts{View: v, Payer: payer, Returns: returns, Place: b.place, Key: b.key,
		Pool: func(id [28]byte) string { return b.pools[id] }, Token: tokenWords(viewClaims(ctx, v)), Quote: escapeUnsafe})}
}

// describeFor is the board for somebody who is asked for a signature.
func (b *nameBook) describeFor(ctx context.Context, v txview.TxView, mine func(txview.ViewOutput) bool) board {
	return board{Board: effect.Describe(effect.Facts{View: v, Me: true, Returns: mine, Place: b.place, Key: b.key,
		Pool: func(id [28]byte) string { return b.pools[id] }, Token: tokenWords(viewClaims(ctx, v)), Quote: escapeUnsafe})}
}

// askedBoard is the board of a peer's request.
func (r *partyRun) askedBoard(ctx context.Context, rv multisig.Review, owned party.OwnedKeys) board {
	b := loadNames(ctx, r.s.Store, r.env).describeFor(ctx, rv.View, ownOutput(owned, loadOwnScripts(ctx, r.s.Store)))
	b.sigs = effect.Signatures{Partial: true, Lines: []effect.Signature{{Who: "you", As: roleWords(rv.Role),
		Note: "asked by " + safePlain(rv.Coordinator) + ", who sees the other signatures"}}}
	return b
}

// print writes the board, wrapped to cols.
func (b board) print(w io.Writer, cols int) {
	cols = max(cols, minCols)
	line := func(prefix, cont, text string) {
		for _, l := range layout(prefix, cont, text, cols) {
			fmt.Fprintln(w, l)
		}
	}
	fmt.Fprintln(w)
	line("=== IN PLAIN WORDS  ", "    ", b.Title)
	for _, e := range b.Effects {
		line("  * ", "    ", e)
	}
	line("  * ", "    ", b.Cost)
	if len(b.Unexplained) > 0 {
		line("  !! ", "     ", "Not explained here: "+strings.Join(b.Unexplained, "; ")+". The details say more.")
	}
	printSignatures(w, b.sigs, cols)
	fmt.Fprintln(w)
}

// printSignatures writes the footer: who has to sign, and who has.
func printSignatures(w io.Writer, s effect.Signatures, cols int) {
	if len(s.Lines) == 0 {
		return
	}
	fmt.Fprintln(w, "  "+strings.Repeat("-", 40))
	for _, l := range layout("  ", "    ", s.Head(), cols) {
		fmt.Fprintln(w, l)
	}
	for _, r := range s.Rows() {
		for _, l := range layout("    ", "        ", r, cols) {
			fmt.Fprintln(w, l)
		}
	}
}

func roleWords(r custody.Role) string {
	switch r {
	case custody.RolePayment:
		return "pays"
	case custody.RoleStake:
		return "stake key"
	case custody.RolePoolCold:
		return "cold key of the pool"
	case custody.RoleDRep:
		return "DRep key"
	case custody.RolePolicy:
		return "token policy key"
	case custody.RoleCommitteeCold:
		return "committee cold key"
	case custody.RoleCommitteeHot:
		return "committee hot key"
	}
	return safePlain(string(r)) + " key"
}

// signaturesOf is the footer of a collection.
func signaturesOf(ctx context.Context, store ports.NamedStore, env *Env, c signing.Session) effect.Signatures {
	names := partyNamesIn(ctx, store, env)
	var declined map[int]bool
	_ = store.View(ctx, func(r ports.NamedReader) error { // without the record the slot only waits
		var err error
		declined, err = multisig.Declined(r, c)
		return err
	})
	s := effect.Signatures{Needed: c.Needed}
	for i, sl := range c.Slots {
		l := effect.Signature{Who: safePlain(sl.Name), As: roleWords(sl.Role), Signed: sl.Filled(), Note: "by file"}
		if sl.Assigned() {
			l.Who = names(sl.PartyFingerprint)
			l.As += " " + safePlain(sl.Name)
			l.Note = "asked for it"
			if sl.Role == custody.RolePoolCold {
				l.Note = "by file"
			}
			l.Declined = declined[i]
		}
		s.Lines = append(s.Lines, l)
	}
	return s
}

// signersOf is the footer of a transaction whose signatures are made after the answer.
func signersOf(in []txport.SummarySigner, names func(party.Fingerprint) string) effect.Signatures {
	var s effect.Signatures
	for _, x := range in {
		l := effect.Signature{Who: safePlain(x.Name), As: roleWords(x.Role), Note: "signs here when you say yes"}
		if x.Later {
			l.Note = "by file, after this"
		}
		if x.Party != (party.Fingerprint{}) {
			l.Who, l.Note = names(x.Party), "asked after this"
			l.As += " " + safePlain(x.Name)
		}
		s.Lines = append(s.Lines, l)
	}
	return s
}

// partyNamesIn names peers by the operator's own names for them.
func partyNamesIn(ctx context.Context, store ports.NamedStore, env *Env) func(party.Fingerprint) string {
	return func(fp party.Fingerprint) string {
		out := fp.String()
		if store == nil || env == nil || env.Party == nil || env.Party.Registry == nil {
			return out
		}
		_ = store.View(ctx, func(r ports.NamedReader) error {
			if p, err := env.Party.Registry.ByFingerprint(r, fp); err == nil && p.Name != "" {
				out = safePlain(p.Name)
			}
			return nil
		})
		return out
	}
}

// printSummaryBoard is the board of a transaction that is made here, from its own body.
func (a *app) printSummaryBoard(ctx context.Context, store ports.NamedStore, env *Env, s txport.TxSummary) {
	if env == nil || env.TxViewer == nil || len(s.Body) == 0 {
		return
	}
	cols, _ := geometry(a.term)
	view, _, _, err := viewOfTx(env.TxViewer, s.Body)
	if err != nil {
		for _, l := range layout("!! ", "   ", "What it does cannot be put in plain words here: "+shown(err.Error())+". Read the details above.", cols) {
			fmt.Fprintln(a.d.Out, l)
		}
		return
	}
	names := loadNames(ctx, store, env)
	if s.DestAddr != "" && strings.HasPrefix(s.Destination, "$") {
		names.typed[string(s.DestAddr)] = shown(s.Destination) + " (ADA Handle, checked on the chain)"
	}
	b := names.describe(ctx, view, shown(s.Source), func(o txview.ViewOutput) bool { return s.SourceAddr != "" && o.Address == string(s.SourceAddr) })
	b.sigs = signersOf(s.Signers, partyNamesIn(ctx, store, env))
	if s.Stage == "submit" {
		var c *signing.Session
		_ = store.View(ctx, func(r ports.NamedReader) error {
			if rec, err := signings.From(r, env.TxIDs).Load(signing.Ref{Kind: signing.KindPool, Name: s.Account}); err == nil {
				c = &rec.Session
			}
			return nil
		})
		if c != nil && c.Body.ID == s.TxID {
			b.sigs = signaturesOf(ctx, store, env, *c)
		}
	}
	b.print(a.d.Out, cols)
}

// ownOutput reports an output to a payment key or a shared wallet of this workspace.
func ownOutput(owned party.OwnedKeys, shared ownScripts) func(txview.ViewOutput) bool {
	return func(o txview.ViewOutput) bool {
		p, _ := credsOf(o.Address)
		if slices.ContainsFunc(shared.wallets, func(w ownShared) bool {
			a, err := w.wallet.Address(o.Network)
			return err == nil && string(a) == o.Address
		}) {
			return true
		}
		return p != nil && !p.script && slices.Contains(owned.Payment, p.hash)
	}
}

// loadCollection reads a stored collection of either kind.
func loadCollection(ctx context.Context, store ports.NamedStore, ids txport.TxIDCalculator, ref signing.Ref) (c signing.Session, err error) {
	err = store.View(ctx, func(r ports.NamedReader) error {
		rec, err := signings.From(r, ids).Load(ref)
		c = rec.Session
		return err
	})
	return c, err
}

// deskSigning lists the collections that are open, for a driver.
func (r *partyRun) deskSigning(ctx context.Context) []uidesk.Signing {
	lister, ok := r.s.Store.(ports.SourceLister)
	if !ok || r.env.TxIDs == nil {
		return nil
	}
	listing, err := lister.List(ctx)
	if err != nil {
		return nil
	}
	var out []uidesk.Signing
	for _, e := range listing.Entries {
		x := uidesk.Signing{Name: safePlain(e.Ref.Name)}
		ref := signing.Ref{Name: e.Ref.Name}
		switch e.Ref.Kind {
		case ports.PoolDescriptor:
			ref.Kind, x.Title = signing.KindPool, "pool registration"
			x.Open = *command([]string{"pool", "witness", "info"}, e.Ref.Name)
		case ports.MultisigCollection:
			ref.Kind, x.Title = signing.KindStandalone, "transaction"
			x.Open = *command([]string{"tx", "witness", "status"}, e.Ref.Name)
		default:
			continue
		}
		var c signing.Session
		err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
			rec, err := signings.From(rd, r.env.TxIDs).Load(ref)
			c = rec.Session
			if rec.About != nil && rec.About.Kind != "" {
				x.Title = safePlain(rec.About.Kind)
			}
			return err
		})
		if err != nil {
			continue
		}
		s := signaturesOf(ctx, r.s.Store, r.env, c)
		x.Have, x.Need = s.Count()
		x.Waiting, x.Rows, x.Until = s.Waiting(), s.Rows(), r.env.slotTime(ctx, c.TTL)
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b uidesk.Signing) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// watchEvery is how often a watched collection is read again.
const watchEvery = time.Second

// watchSignatures writes the footer of a collection each time a signature comes in,
// until no other is needed, its time is over or ctx ends.
func (a *app) watchSignatures(ctx context.Context, s *session, env *Env, ref signing.Ref, last effect.Signatures) error {
	for {
		c, err := loadCollection(ctx, s.Store, env.TxIDs, ref)
		if err != nil {
			return err
		}
		cols, _ := geometry(a.term)
		now := signaturesOf(ctx, s.Store, env, c)
		if !slices.Equal(now.Rows(), last.Rows()) {
			last = now
			fmt.Fprintf(a.d.Out, "\n%s UTC\n", env.Clock.Now().UTC().Format(time.DateTime))
			printSignatures(a.d.Out, now, cols)
		}
		if now.Complete() {
			return nil
		}
		if end := env.slotTime(ctx, c.TTL); !end.IsZero() && !env.Clock.Now().Before(end) {
			fmt.Fprintln(a.d.Out, "Its time is over: no signature can complete it any more.")
			return nil
		}
		t := time.NewTimer(watchEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

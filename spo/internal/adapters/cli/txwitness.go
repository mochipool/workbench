package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

// Transactions other than a pool registration whose signatures come from several
// computers: --collect NAME on the command that builds one opens a collection under
// NAME, and the commands here bring the signatures in and send it.

const collectHelp = "do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed"

// collectHint is added to a refusal for a missing signing key.
const collectHint = "Is the key on another computer? Pass --collect NAME: with its public half stored here, its signature comes later (spo tx witness)"

// collectNeeds are the needs that --collect adds.
var collectNeeds = []Need{CapParty, CapClock, CapGenesis, CapTxView, CapTxID}

// collectSpec makes the command's environment fit for --collect.
func collectSpec(spec envSpec, name string) envSpec {
	if name != "" {
		spec.sealed = true
		spec.needs = append(append([]Need(nil), spec.needs...), collectNeeds...)
	}
	return spec
}

// collector opens the collection name for the transaction of a command, and says
// what to do next; nil when name is empty.
//
// spec: SPO-Xparty-PRE-301
func (a *app) collector(s *session, env *Env, o WireOptions, name string) txflow.Collector {
	if name == "" {
		return nil
	}
	r := &partyRun{a: a, s: s, env: env, o: o}
	return func(ctx context.Context, in txflow.Collecting) error {
		c, err := r.collectionCoordinator()
		if err != nil {
			return err
		}
		if _, err := c.OpenCollecting(ctx, name, in); err != nil {
			if errors.Is(err, multisig.ErrCollectionExists) {
				return fmt.Errorf("%w: %s. Look at it: spo tx witness status %s", err, name, name)
			}
			return err
		}
		w := a.d.Out
		fmt.Fprintf(w, "Nothing was sent. The transaction %s waits under the name %s.\n", in.Body.ID, name)
		if env.Canonicalizer == nil {
			fmt.Fprintln(w, "NOT CHECKED: whether a hardware wallet accepts its form (the converter is not here). A key in a file signs it as it is.")
		}
		warnWaiting(w, name, in.TTL, env.slotTime(ctx, in.TTL), env.Clock.Now())
		return r.printCollection(ctx, name)
	}
}

// slotKeyName is what the holder of a slot gives to --key.
func slotKeyName(slot string) string { return strings.TrimSuffix(slot, ".staking") }

// collectFileHint is the way of a signature by file.
func collectFileHint(name, slot string) string {
	return fmt.Sprintf("spo tx witness export %s %s FILE, carry FILE to the computer with the key, there: spo tx witness sign FILE --key %s, carry it back: spo tx witness import %s FILE", name, slot, slotKeyName(slot), name)
}

// printCollection writes the state of a collection and the next step of each slot.
func (r *partyRun) printCollection(ctx context.Context, name string) error {
	c, err := r.coordinator()
	if err != nil {
		return err
	}
	info, err := c.Standalone(ctx, name)
	if err != nil {
		return collectionErr(err, name)
	}
	w, coll := r.a.d.Out, info.Coll
	fmt.Fprintf(w, "Collection %s: %s\n", safePlain(name), safeText(info.About.Kind))
	fmt.Fprintf(w, "  tx id        %s\n", coll.Body.ID)
	fmt.Fprintf(w, "  paid by      %s\n", safeText(info.About.FromName))
	now := r.env.Clock.Now()
	fmt.Fprintf(w, "  valid until  %s\n", validText(coll.TTL, r.env.slotTime(ctx, coll.TTL), now))
	state := signing.State("")
	if slot, err := (multisig.Chain{Tip: r.env.Tip, Genesis: r.env.Genesis}).Slot(ctx, now); err != nil {
		fmt.Fprintf(w, "  state        not known: %s\n", safeText(err.Error()))
	} else {
		state = coll.StateAtTip(slot)
		fmt.Fprintf(w, "  state        %s\n", state)
	}
	byParty, open := false, len(coll.Missing())
	fmt.Fprintf(w, "  signatures   %s\n", signedText(coll))
	for _, s := range coll.Slots {
		who := ""
		switch {
		case s.Filled():
			who = "signed"
		case open == 0:
			who = "not needed any more"
		case s.Assigned():
			byParty, who = true, "missing, asked from "+r.partyLabel(ctx, s.PartyFingerprint)
		default:
			who = "missing, by file"
		}
		fmt.Fprintf(w, "    %-28s %-10s %s\n", safeText(s.Name), s.Role, who)
	}
	switch {
	case state == signing.Expired:
		fmt.Fprintf(w, "Its time is over: spo tx witness clear %s, and build it again.\n", name)
		return nil
	case open == 0:
		fmt.Fprintf(w, "%s Send it: spo tx witness send %s\n", completeText(coll), name)
		return nil
	}
	fmt.Fprintln(w, "Next:")
	if byParty {
		fmt.Fprintf(w, "  Ask the enrolled parties: spo party request queue %s (over a session), or spo party request export %s --out DIR (by file).\n", name, name)
	}
	for _, s := range coll.Slots {
		if s.Filled() || s.Assigned() {
			continue
		}
		fmt.Fprintf(w, "  %s: %s\n", safeText(s.Name), collectFileHint(name, s.Name))
		if s.MayAssign() {
			fmt.Fprintf(w, "    or from an enrolled party over a session: spo tx witness assign %s %s PARTY\n", name, s.Name)
		}
	}
	fmt.Fprintf(w, "  All that go by file, in the offline transfer file: spo offline witness add %s\n", name)
	fmt.Fprintf(w, "  Then: spo tx witness send %s\n", name)
	return nil
}

// signedText says how many signatures are in. Of a shared wallet only some of the
// members who are asked have to sign.
func signedText(c signing.Session) string {
	if c.Needed > 0 && c.Needed < len(c.Slots) {
		return fmt.Sprintf("%d of %d signed (any %d of the %d members asked)", c.Needed-c.StillNeeded(), c.Needed, c.Needed, len(c.Slots))
	}
	return fmt.Sprintf("%d of %d signed", len(c.Slots)-len(c.Missing()), len(c.Slots))
}

func completeText(c signing.Session) string {
	if c.Enough() && c.Needed < len(c.Slots) {
		return fmt.Sprintf("The shared wallet has the %d signatures that it asks for.", c.Needed)
	}
	return "Every slot is signed."
}

// missingText names the open slots, and how many of them are wanted when not all are.
func missingText(c signing.Session) string {
	m := c.Missing()
	t := safeText(strings.Join(m, ", "))
	if n := c.StillNeeded(); n < len(m) {
		return fmt.Sprintf("%d of %s", n, t)
	}
	return t
}

func collectionErr(err error, name string) error {
	if errors.Is(err, multisig.ErrNoCollection) {
		return fmt.Errorf("%w: %s. The open ones: spo tx witness list", err, name)
	}
	return err
}

func printAux(w io.Writer, aux *txview.AuxView) {
	if aux == nil {
		return
	}
	fmt.Fprintf(w, "Metadata  (%d label(s))\n", len(aux.Labels))
	for _, l := range aux.Labels {
		fmt.Fprintf(w, "  label %d  %s\n", l.Label, escapeUnsafe(l.Value))
		for _, m := range l.Messages {
			fmt.Fprintf(w, "    message  %s\n", safeText(m))
		}
	}
	fmt.Fprintln(w)
}

func (a *app) txWitnessCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "witness",
		Short: "Signatures of a transaction that was built with --collect: list, status, export, sign, import, assign, tell, send, clear",
		Long: `A command that takes --collect NAME (wallet send, wallet send-assets, wallet
claim-rewards, wallet shared send, delegate, claim-rewards and deregister, asset
mint and burn, stake register, delegate, vote-delegate and deregister, pool retire,
drep register and retire, committee authorize and resign, action submit, vote
submit) builds its transaction and keeps it under NAME instead of
sending it. The keys in this workspace sign at once. Every other signature comes
back as a witness file, or, for a stake key and for a member of the shared wallet
that pays, from an enrolled party over a session.
Then spo tx witness send NAME sends exactly the transaction that was signed.

The signatures of a pool registration are under spo pool witness.`,
	}
	c.AddCommand(a.txwListCommand(), a.txwStatusCommand(), a.txwExportCommand(), a.txwImportCommand(), a.txwAssignCommand(),
		a.txwTellCommand(), a.txwSendCommand(), a.txwClearCommand(), a.txwShowCommand(), a.witnessSignCommand())
	return c
}

// collected runs fn with the coordinator over an open workspace.
func (a *app) collected(cmd *cobra.Command, f *chainFlags, needs []Need, fn func(ctx context.Context, r *partyRun, c multisig.Coordinator) error) error {
	return a.party(cmd, f, append([]Need{CapTxID, CapClock, CapTxView}, needs...), func(ctx context.Context, r *partyRun) error {
		c, err := r.coordinator()
		if err != nil {
			return err
		}
		return fn(ctx, r, c)
	})
}

func (a *app) txwListCommand() *cobra.Command {
	var f chainFlags
	cmd := &cobra.Command{
		Use: "list", Short: "List the transactions that wait for signatures", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.collected(cmd, &f, nil, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				names, err := c.Standalones(ctx)
				if err != nil {
					return err
				}
				if len(names) == 0 {
					fmt.Fprintln(a.d.Out, "No transaction waits for signatures. (Pool registrations: spo pool witness status POOL)")
				}
				for _, n := range names {
					info, err := c.Standalone(ctx, n)
					if err != nil {
						return err
					}
					fmt.Fprintf(a.d.Out, "%-20s %-22s %s, valid until %s\n", safePlain(n), safeText(info.About.Kind),
						signedText(info.Coll), validText(info.Coll.TTL, r.env.slotTime(ctx, info.Coll.TTL), r.env.Clock.Now()))
				}
				return nil
			})
		},
	}
	addChainFlags(cmd, &f, false)
	return cmd
}

func (a *app) txwStatusCommand() *cobra.Command {
	var watch bool
	var f chainFlags
	cmd := &cobra.Command{
		Use: "status <name>", Short: "Show what a waiting transaction does, which signatures are in, and the next step", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.collected(cmd, &f, nil, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				if err := r.printCollection(ctx, args[0]); err != nil {
					return err
				}
				info, err := c.Standalone(ctx, args[0])
				if err != nil {
					return err
				}
				view, _, parts, err := viewOfTx(r.env.TxViewer, info.Coll.Body.CBOR)
				if err != nil {
					return err
				}
				fmt.Fprintln(a.d.Out)
				printTxView(a.d.Out, view, viewClaims(ctx, view))
				printFileParts(a.d.Out, view, parts)
				b := loadNames(ctx, r.s.Store, r.env).describe(ctx, view, shown(info.About.FromName), func(o txview.ViewOutput) bool {
					return info.About.FromAddr != "" && o.Address == info.About.FromAddr
				})
				b.sigs = signaturesOf(ctx, r.s.Store, r.env, info.Coll)
				cols, _ := geometry(a.term)
				b.print(a.d.Out, cols)
				if watch && !b.sigs.Complete() {
					fmt.Fprintln(a.d.Out, "Waiting for signatures. Ctrl-C ends the watch and changes nothing.")
					return a.watchSignatures(ctx, r.s, r.env, signing.Ref{Kind: signing.KindStandalone, Name: args[0]}, b.sigs)
				}
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&watch, "watch", false, "stay, and show the signatures again as each comes in")
	addChainFlags(cmd, &f, false)
	return cmd
}

// viewOfTx decodes a transaction for display, also one that nobody may sign.
func viewOfTx(v reviewport.TxViewer, tx []byte) (txview.TxView, *txview.AuxView, pool.FileParts, error) {
	fail := func(err error) (txview.TxView, *txview.AuxView, pool.FileParts, error) {
		return txview.TxView{}, nil, pool.FileParts{}, err
	}
	body, err := v.BodyOf(tx)
	if err != nil {
		return fail(err)
	}
	view, err := v.View(body)
	if err != nil {
		return fail(err)
	}
	parts, err := poolops.PartsOf(v, tx, body, view)
	if err != nil {
		return fail(err)
	}
	raw, err := v.AuxOf(tx)
	if err != nil {
		return fail(err)
	}
	if len(raw) == 0 {
		return view, nil, parts, nil
	}
	aux, err := v.ViewAux(raw)
	return view, &aux, parts, err
}

func (a *app) txwExportCommand() *cobra.Command {
	var overwrite bool
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "export <name> <slot> <file>",
		Short: "Write the witness file of an open signature, for the computer that has the key",
		Long: `Write the witness file of <slot> (spo tx witness status NAME lists them) to <file>.
It holds the whole unsigned transaction and no secret. The computer that has the
key signs it with spo tx witness sign FILE --key KEY; a pool's cold key is named
POOL.node, a DRep key NAME.drep. Bring the file back with spo tx witness import.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.collected(cmd, &f, nil, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				slot, b, err := c.ExportFile(ctx, args[0], args[1])
				if err != nil {
					return collectionErr(err, args[0])
				}
				if err := writeNew(args[2], b, overwrite); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote what %s is to sign to %s. It holds no secret.\nThere: spo tx witness sign %s --key %s\nBack here: spo tx witness import %s FILE\n",
					safeText(slot.Name), args[2], filepath.Base(args[2]), slotKeyName(slot.Name), args[0])
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace the file")
	addChainFlags(cmd, &f, false)
	return cmd
}

func (a *app) txwImportCommand() *cobra.Command {
	var overwrite bool
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "import <name> <file>",
		Short: "Take a signed witness file into the transaction it was made for",
		Long: `Verify the signature in <file> over the stored transaction and the key of its slot,
and keep it. A file for another transaction is refused. The file carries no
authenticated sender.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.collected(cmd, &f, []Need{CapGenesis, CapTip}, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				b, err := readBounded(args[1], maxWitnessFile)
				if err != nil {
					return err
				}
				in, err := c.ImportWitness(ctx, args[0], b, overwrite)
				if errors.Is(err, signing.ErrSlotFilled) {
					return &explained{msg: err.Error() + "\npass --overwrite to replace it", err: err}
				}
				if err != nil {
					return collectionErr(err, args[0])
				}
				if in.Unchanged {
					fmt.Fprintf(a.d.Out, "The signature of %s is here already: nothing was changed.\n", safeText(in.Slot))
				} else {
					fmt.Fprintf(a.d.Out, "Imported the signature of %s: it verifies against the stored transaction and the slot's key.\n", safeText(in.Slot))
				}
				cols, _ := geometry(a.term)
				printSignatures(a.d.Out, signaturesOf(ctx, r.s.Store, r.env, in.Coll), cols)
				if len(in.Coll.Missing()) > 0 {
					fmt.Fprintf(a.d.Out, "Still missing: %s\n", missingText(in.Coll))
					return nil
				}
				fmt.Fprintf(a.d.Out, "%s Send it: spo tx witness send %s\n", completeText(in.Coll), args[0])
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace a signature the slot already holds")
	addChainFlags(cmd, &f, false)
	return cmd
}

func (a *app) txwAssignCommand() *cobra.Command {
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "assign <name> <slot> <party|external>",
		Short: "Say which enrolled party is asked for the signature of a stake key or a shared wallet's member",
		Long: `Give the open signature of a stake key, or of a member of the shared wallet that
the transaction pays from, to the enrolled party <party>, or to "external" (a
witness file). The transaction and the signatures collected so far stay. Every
other key signs by witness file only.

A member signs over a session when its own workspace has the same shared wallet
(spo wallet shared new) and it lets you ask for a payment key: on its computer,
spo party scope YOU --key-role payment --shared-wallet THEIR-NAME-OF-IT.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.collected(cmd, &f, []Need{CapGenesis, CapTip}, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				slot := args[1]
				if !strings.Contains(slot, ".") {
					slot += ".staking"
				}
				res, err := c.Assign(ctx, multisig.CollectionRef{Kind: multisig.KindStandalone, Name: args[0]}, slot, args[2])
				if errors.Is(err, signing.ErrUnknownSlot) && slot != args[1] {
					// the slot of another key has the bare name: say how that one signs
					slot = args[1]
					res, err = c.Assign(ctx, multisig.CollectionRef{Kind: multisig.KindStandalone, Name: args[0]}, slot, args[2])
				}
				if errors.Is(err, multisig.ErrNotAssignable) {
					return fmt.Errorf("%w. This one signs by file: %s", err, collectFileHint(args[0], slot))
				}
				if err != nil {
					return collectionErr(partyIdentityErr(err), args[0])
				}
				if res.To == (party.Fingerprint{}) {
					fmt.Fprintf(a.d.Out, "%s signs by file: %s\n", res.Slot, collectFileHint(args[0], res.Slot))
					return nil
				}
				fmt.Fprintf(a.d.Out, "%s is asked from %s.\nNext: spo party request queue %s\n", res.Slot, r.partyLabel(ctx, res.To), args[0])
				return nil
			})
		},
	}
	addChainFlags(cmd, &f, false)
	return cmd
}

func (a *app) txwClearCommand() *cobra.Command {
	var yes bool
	var f chainFlags
	cmd := &cobra.Command{
		Use: "clear <name> [--yes]", Short: "Give a waiting transaction up", Args: cobra.ExactArgs(1),
		Long: `Discard the transaction <name> and the signatures collected for it, after asking.
Parties that were asked are told. What it was made from (a retirement certificate,
a vote file) stays. A witness file that was signed already is still a signature: a
transaction whose signatures are all out of your hands can be sent by whoever has
them until its time is over.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.collected(cmd, &f, nil, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				if _, err := c.Standalone(ctx, args[0]); err != nil {
					return collectionErr(err, args[0])
				}
				ok, err := a.confirm(ctx, "Discard the transaction "+args[0]+"? The signatures collected so far are lost.", yes)
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(a.d.Out, "Nothing was changed.")
					return nil
				}
				if err := c.Discard(ctx, args[0]); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Discarded %s.\n", args[0])
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "answer yes to the question")
	addChainFlags(cmd, &f, false)
	return cmd
}

func (a *app) txwShowCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "show <file>",
		Short: "Show what the transaction in a witness file does, without signing it",
		Long: `Decode the transaction of a witness file and show it with the warnings that its
signer sees. No key and no workspace password is needed: a co-owner can read
what the pool is about to vote, or that it is about to retire, before the holder of
the cold key signs.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{config: true, local: true, needs: []Need{CapTxView, CapTxID}}, func(ctx context.Context, _ *session, env *Env, o WireOptions) error {
				b, err := readBounded(args[0], maxWitnessFile)
				if err != nil {
					return err
				}
				tf, err := pool.ParseTransferFile(b)
				if err != nil {
					return err
				}
				tx, err := pool.ParseTxEnvelope(tf.TxBody)
				if err != nil {
					return err
				}
				id, err := env.TxIDs.TransactionID(tx)
				if err != nil {
					return err
				}
				view, aux, parts, err := viewOfTx(env.TxViewer, tx)
				if err != nil {
					return err
				}
				magic, err := networkMagic(o)
				if err != nil {
					return err
				}
				if err := view.CheckNetwork(txview.NetworkIDOf(magic)); err != nil {
					return err
				}
				hidden, err := parts.CheckFile(view, txview.NetworkIDOf(magic))
				if err != nil {
					return err
				}
				f := alertFacts{view: view, aux: aux, scripts: parts.Scripts}
				if role := pool.RoleOfSlot(tf.SigningName); role != custody.RolePayment && role != custody.RoleStake {
					if e, err := keyfile.ParseEnvelope(tf.SigningVKey); err == nil {
						if k, err := e.Key32(); err == nil {
							f.role, f.key = role, txbuild.HashKey(k)
						}
					}
				}
				w := a.d.Out
				cols, _ := geometry(a.term)
				printAlertsAs(w, "WHAT ITS SIGNER IS WARNED OF (worked out from the transaction itself)", fileReview{alertFacts: f, parts: parts}.alerts(), cols)
				printTxView(w, view, viewClaims(ctx, view))
				printFileParts(w, view, parts)
				printAux(w, aux)
				state := "not signed yet"
				if tf.Signed() {
					state = "signed"
				}
				fmt.Fprintf(w, "Transaction %s, for %s: %s. Nothing was signed here.\n", id, safeText(tf.SigningName), state)
				for _, u := range hidden {
					fmt.Fprintf(w, "NOT SHOWN IN FULL: %s\n", safeText(u))
				}
				return nil
			})
		},
	}
	return cmd
}

// tellText says what a transaction does in the words of a message to a peer.
func tellText(kind string, id chain.TxID, end string, view txview.TxView, parts pool.FileParts) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Planned: %s.\n", kind)
	for _, v := range view.Votes {
		fmt.Fprintf(&b, "- votes %s as %s on %x#%d\n", v.Vote, v.Voter, v.ActionTx[:], v.ActionIx)
	}
	for _, c := range view.Certificates {
		switch {
		case c.Kind == txview.CertPoolRetirement && c.Epoch != nil:
			fmt.Fprintf(&b, "- RETIRES the pool %s at epoch %d\n", chain.PoolID(c.Pool).Bech32(), *c.Epoch)
		case c.HasPool:
			fmt.Fprintf(&b, "- %s, pool %s\n", c.Kind, chain.PoolID(c.Pool).Bech32())
		default:
			fmt.Fprintf(&b, "- %s %s\n", c.Kind, c.Credential)
		}
	}
	for _, x := range view.Withdrawals {
		fmt.Fprintf(&b, "- withdraws %s from %s\n", adaText(x.Lovelace), x.Account)
	}
	for _, m := range view.Mint {
		fmt.Fprintf(&b, "- mints (a burn is negative) %d %s\n", m.Quantity, assetText(chain.AssetID{Policy: m.Policy, Name: m.Name}))
	}
	for _, a := range parts.Actions {
		fmt.Fprintf(&b, "- proposes %s, deposit %s back to %s\n", a.Kind, adaText(uint64(a.Deposit)), a.Return)
		for _, w := range a.Withdrawals {
			fmt.Fprintf(&b, "  that takes %s from the treasury to %s\n", adaText(uint64(w.Amount)), w.Account)
		}
	}
	for _, o := range view.Outputs {
		fmt.Fprintf(&b, "- pays %s to %s\n", outputText(o), o.Address)
	}
	fmt.Fprintf(&b, "- fee %s\n", adaText(view.Fee))
	fmt.Fprintf(&b, "Transaction %s, valid until %s. When it is sent, check it yourself: spo tx status %s", id, end, id)
	return b.String()
}

func (a *app) txwTellCommand() *cobra.Command {
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "tell <name> <party>...",
		Short: "Send peers a message that says what a waiting transaction does",
		Long: `Queue a text message to each enrolled <party> that says what the transaction
<name> does, worked out from the transaction itself: the votes with their action
ids, a retirement with its epoch, delegations, withdrawals, payments, and the
transaction id. You see the text first and are asked. It informs co-owners; it asks
for no signature, and to them it is your word until they look the id up.`,
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.collected(cmd, &f, nil, func(ctx context.Context, r *partyRun, c multisig.Coordinator) error {
				info, err := c.Standalone(ctx, args[0])
				if err != nil {
					return collectionErr(err, args[0])
				}
				view, _, parts, err := viewOfTx(r.env.TxViewer, info.Coll.Body.CBOR)
				if err != nil {
					return err
				}
				note := party.Note{Text: tellText(info.About.Kind, info.Coll.Body.ID, validText(info.Coll.TTL, r.env.slotTime(ctx, info.Coll.TTL), r.env.Clock.Now()), view, parts)}
				if err := note.Validate(); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "%s\n\n", safeText(note.Text))
				ok, err := a.askYes(ctx, "Send this message to "+strings.Join(args[1:], ", ")+"?")
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(a.d.Out, "Nothing was sent.")
					return nil
				}
				items, err := r.node().QueueMail(ctx, args[1:], note, mail.DefaultTTL)
				if err != nil {
					return partyIdentityErr(err)
				}
				return r.printQueued(ctx, items)
			})
		},
	}
	addChainFlags(cmd, &f, false)
	return cmd
}

func (a *app) txwSendCommand() *cobra.Command {
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "send <name>",
		Short: "Send a transaction whose signatures are all in",
		Long: `Assemble the transaction <name> with the collected signatures, show it, ask, and
submit it (light and online mode) or queue it (offline). Nothing is built again:
what goes out is what every holder signed. There is no --yes. A record that waits
for the transaction (the retirement of a pool) is applied once it is confirmed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			needs := append([]Need{CapTip, CapParams}, stakeTxNeeds()...)
			spec := envSpec{flags: &f, config: true, needs: append(needs, collectNeeds...), sealed: true, settles: true}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, o WireOptions) error {
				r := &partyRun{a: a, s: s, env: env, o: o}
				c, err := r.collectionCoordinator()
				if err != nil {
					return err
				}
				if _, err := c.Standalone(ctx, args[0]); err != nil {
					return collectionErr(err, args[0])
				}
				params, err := env.Params.ProtocolParameters(ctx)
				if err != nil {
					return fmt.Errorf("protocol parameters: %w", err)
				}
				w := a.d.Out
				pl := a.pipeline(s, env, false)
				var owned party.OwnedKeys
				if keys, err := loadStoreKeys(ctx, s.Store); err == nil {
					owned = keys.Owned()
				}
				shared := loadOwnScripts(ctx, s.Store)
				ask := func(ctx context.Context, info multisig.StandaloneInfo, _ txview.TxView, aux *txview.AuxView) (bool, error) {
					cols, _ := geometry(a.term)
					// what the collection was checked with leaves out what is explained
					view, _, parts, err := poolops.ReadFileTx(env.TxViewer, info.Coll.Body.CBOR, txview.NetworkIDOf(c.NetworkMagic))
					if err != nil {
						return false, err
					}
					f := alertFacts{view: view, aux: aux, scripts: parts.Scripts, owned: owned, shared: shared}
					printAlerts(w, fileReview{alertFacts: f, parts: parts}.alerts(), cols)
					printTxView(w, view, viewClaims(ctx, view))
					printFileParts(w, view, parts)
					printAux(w, aux)
					fmt.Fprintf(w, "Collection %s (%s), all %d signatures are in.\n  tx id        %s\n  valid until  %s\n", safePlain(args[0]), safeText(info.About.Kind),
						len(info.Coll.Slots)-info.Coll.Unsigned(), info.Coll.Body.ID, validText(info.Coll.TTL, env.slotTime(ctx, info.Coll.TTL), env.Clock.Now()))
					for _, n := range info.About.Notes {
						fmt.Fprintf(w, "  NOT CHECKED  %s\n", shown(n))
					}
					b := loadNames(ctx, s.Store, env).describe(ctx, view, shown(info.About.FromName), func(o txview.ViewOutput) bool {
						return info.About.FromAddr != "" && o.Address == info.About.FromAddr
					})
					b.sigs = signaturesOf(ctx, s.Store, env, info.Coll)
					b.print(w, cols)
					ans, err := a.term.ReadLine(ctx, "Do you want to "+routeVerb(pl.Route())+" this transaction? [y/N] ")
					if errors.Is(err, ErrNoTerminal) {
						return false, errors.New("no terminal to ask on; this command is always asked and has no --yes")
					}
					ans = strings.ToLower(strings.TrimSpace(ans))
					return ans == "y" || ans == "yes", err
				}
				res, err := c.Send(ctx, multisig.SendRequest{Name: args[0], Pipeline: pl, Params: params, Confirm: ask})
				if err != nil {
					switch {
					case errors.Is(err, txflow.ErrDeclined):
						return fmt.Errorf("%w: nothing was sent, and the collection stays", err)
					case errors.Is(err, multisig.ErrNotComplete):
						return fmt.Errorf("%w. See: spo tx witness status %s", err, args[0])
					case errors.Is(err, chain.ErrSubmitOutcomeUnknown):
						return fmt.Errorf("%w\nThe collection stays: spo tx status %s says whether it arrived; if not, send the same transaction again", err, res.TxID)
					}
					return err
				}
				if res.Submitted {
					fmt.Fprintf(w, "Submitted transaction %s through %s.\n", res.TxID, env.Source(CapSubmit))
				} else {
					fmt.Fprintf(w, "Queued transaction %s in %s. Submit it from an online machine.\n", res.TxID, o.TransferFile)
				}
				if res.Pending != nil {
					a.reportPending(w, pendingWhat(*res.Pending), res.Queued, s)
				}
				return nil
			})
		},
	}
	addSettleFlags(cmd, &f, true)
	return cmd
}

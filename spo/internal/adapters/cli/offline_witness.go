package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/airgap"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// The witness files of a registration (spo pool witness) and of a transaction built
// with --collect (spo tx witness), carried inside the transfer file: one file goes to
// the computer without a network and comes back. The files are the same ones, and so
// are the use cases that sign and import them.

func (a *app) offlineWitnessCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "witness",
		Short: "Signing requests inside the transfer file: add, list, sign, import",
		Long: `Carry the signatures that are missing in the transfer file, in place of one witness
file each. On the computer that holds the transaction: add. On the computer with the
key, a pool's cold key for example: list, then sign, which shows the whole
transaction and asks. Back on the first one: import.

What travels are witness files, attached as the upstream scripts attach them.`,
	}
	c.AddCommand(a.offlineWitnessAddCommand(), a.offlineWitnessListCommand(), a.offlineWitnessSignCommand(), a.offlineWitnessImportCommand())
	return c
}

// carrier is what the subcommands that open the workspace work with.
type carrier struct {
	r *partyRun
	// c is nil where the workspace keeps no transactions of --collect (an
	// upstream directory).
	c *multisig.Coordinator
}

func (a *app) carrier(s *session, env *Env, o WireOptions) (carrier, error) {
	out := carrier{r: &partyRun{a: a, s: s, env: env, o: o}}
	if a.upstream || !env.Has(CapParty) {
		return out, nil
	}
	c, err := out.r.collectionCoordinator()
	out.c = &c
	return out, err
}

// collection finds the open collection name. standalone says that it is one of
// --collect; found is false when there is none under the name.
func (k carrier) collection(ctx context.Context, name string) (coll signing.Session, standalone, found bool, err error) {
	if k.c != nil {
		info, err := k.c.Standalone(ctx, name)
		if err == nil {
			return info.Coll, true, true, nil
		}
		if !errors.Is(err, multisig.ErrNoCollection) {
			return coll, false, false, err
		}
	}
	d, err := readDescriptorOf(ctx, k.r.s.Store, name)
	if errors.Is(err, errNoDescriptor) {
		return coll, false, false, nil
	}
	if err != nil {
		return coll, false, false, err
	}
	c, err := d.Collection(k.r.env.TxIDs.TransactionID)
	if err != nil || c == nil {
		return coll, false, false, err
	}
	return *c, false, true, nil
}

func (a *app) carriedWitnesses(env *Env, o WireOptions) (airgap.CarriedWitnesses, error) {
	magic, err := networkMagic(o)
	return airgap.CarriedWitnesses{Bundle: env.Bundle, TxIDs: env.TxIDs, Viewer: env.TxViewer, Network: txview.NetworkIDOf(magic)}, err
}

func (a *app) offlineWitnessAddCommand() *cobra.Command {
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "add <name> [slot...] [--transfer-file PATH]",
		Short: "Put the open signatures of a transaction into the transfer file",
		Long: `Put a signing request for each open signature of <name> into the transfer file:
<name> is a pool whose registration waits for signatures (spo pool register
--allow-pending) or a transaction built with --collect. Without <slot> these are all
that are open and that no enrolled party is asked for; a slot is an owner (NAME or
NAME.staking), the payer, or POOL.node for the cold key of a pool.

The transfer file must exist (spo offline new). A request holds the whole unsigned
transaction and no secret. Adding it again changes nothing.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := envSpec{flags: &f, config: true, needs: []Need{CapBundle, CapClock, CapTxID, CapGenesis, CapTip}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, o WireOptions) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				k, err := a.carrier(s, env, o)
				if err != nil {
					return err
				}
				coll, standalone, found, err := k.collection(ctx, name)
				if err != nil {
					return err
				}
				if !found {
					return fmt.Errorf("%w: %s. A pool's opens with spo pool register %s PAYER --allow-pending, any other with --collect NAME (spo tx witness list)", poolops.ErrNoCollection, name, name)
				}
				tip, err := env.Tip.Tip(ctx)
				if err != nil {
					return fmt.Errorf("current slot: %w", err)
				}
				if coll.State(tip.Slot) == signing.Expired {
					return fmt.Errorf("%w: ttl %d, tip %d", poolops.ErrWitnessExpired, coll.TTL, tip.Slot)
				}
				slots := args[1:]
				if len(slots) == 0 {
					for _, sl := range coll.Slots {
						if !sl.Filled() && !sl.Assigned() && !coll.Enough() {
							slots = append(slots, sl.Name)
						}
					}
				}
				w := a.d.Out
				if len(slots) == 0 {
					fmt.Fprintf(w, "No signature of %s is open for a witness file: nothing was added.\n", name)
					return nil
				}
				var keys []string
				for _, word := range slots {
					var slot signing.Slot
					var file []byte
					if standalone {
						slot, file, err = k.c.ExportFile(ctx, name, word)
					} else {
						slot, file, err = poolops.ExportWitness{Store: s.Store, TxIDs: env.TxIDs, Clock: env.Clock}.Run(ctx, name, word)
					}
					if err != nil {
						return err
					}
					key := pool.TransferFileName(name, slot.Name, coll.ID) + transfer.WitnessSuffix
					did, err := airgap.PutWitness{Bundle: env.Bundle, Clock: env.Clock}.Run(ctx, key, file)
					if errors.Is(err, airgap.ErrCarriedSigned) {
						return fmt.Errorf("%w. Take it in: spo offline witness import", err)
					}
					if err != nil {
						return err
					}
					word := map[airgap.PutOutcome]string{airgap.PutAdded: "Added", airgap.PutUnchanged: "Already there:", airgap.PutReplaced: "Replaced"}[did]
					fmt.Fprintf(w, "%s %s, which asks for the signature of %s.\n", word, key, slot.Name)
					keys = append(keys, slotKeyName(slot.Name))
				}
				fmt.Fprintf(w, "Transaction %s, valid until %s.\nCarry %s to the computer with the key. It holds no secret.\n", coll.Body.ID,
					validText(coll.TTL, env.slotTime(ctx, coll.TTL), env.Clock.Now()), o.TransferFile)
				for _, key := range keys {
					fmt.Fprintf(w, "There: spo offline witness sign --key %s\n", key)
				}
				fmt.Fprintf(w, "Back here: spo offline witness import\n")
				return nil
			})
		},
	}
	addChainFlags(cmd, &f, false)
	addTransferFlag(cmd, &f.transfer)
	return cmd
}

// carriedEffect says in a few words what a transaction does. The review before the
// signature says it in full.
func carriedEffect(v txview.TxView) string {
	var out []string
	for _, c := range v.Certificates {
		out = append(out, string(c.Kind))
	}
	for _, x := range v.Votes {
		out = append(out, "votes "+shownAny(x.Vote))
	}
	if n := len(v.Mint); n > 0 {
		out = append(out, fmt.Sprintf("makes or destroys %d %s of token", n, plural(n, "kind", "kinds")))
	}
	if n := len(v.Proposals); n > 0 {
		out = append(out, fmt.Sprintf("%d %s of a governance action", n, plural(n, "proposal", "proposals")))
	}
	if n := len(v.Withdrawals); n > 0 {
		out = append(out, fmt.Sprintf("%d %s", n, plural(n, "withdrawal", "withdrawals")))
	}
	var sum uint64
	for _, o := range v.Outputs {
		if sum+o.Lovelace < sum { // no such amount exists
			sum = ^uint64(0)
			break
		}
		sum += o.Lovelace
	}
	out = append(out, fmt.Sprintf("%d %s of %s", len(v.Outputs), plural(len(v.Outputs), "output", "outputs"), adaText(sum)), "fee "+adaText(v.Fee))
	return shown(strings.Join(out, ", "))
}

func roleWord(r custody.Role) string {
	switch r {
	case custody.RolePoolCold:
		return "the COLD KEY of a pool"
	case custody.RoleStake:
		return "a stake key"
	}
	if w := map[custody.Role]string{custody.RoleDRep: "a DREP KEY", custody.RoleCommitteeCold: "a COMMITTEE COLD KEY", custody.RoleCommitteeHot: "a COMMITTEE HOT KEY",
		custody.RolePolicy: "a POLICY KEY"}[r]; w != "" {
		return w
	}
	return "a payment key"
}

func (a *app) printCarried(ctx context.Context, w io.Writer, env *Env, c airgap.CarriedWitness) {
	state := "open"
	switch {
	case c.Err != nil:
		state = "REFUSED"
	case c.Signed:
		state = "signed"
	}
	fmt.Fprintf(w, "%-8s %s\n", state, safeText(c.Key))
	if c.Err != nil {
		fmt.Fprintf(w, "    why          %s\n", shown(c.Err.Error()))
	}
	if len(c.Tx) == 0 {
		return
	}
	fmt.Fprintf(w, "    asks for     %s, as %s\n", safeText(c.Request.SigningName), roleWord(c.Request.Role()))
	fmt.Fprintf(w, "    transaction  %s, valid until %s\n", c.TxID, validText(c.Request.TTL, env.slotTime(ctx, c.Request.TTL), env.Clock.Now()))
	if view, _, _, err := viewOfTx(env.TxViewer, c.Tx); err == nil {
		fmt.Fprintf(w, "    in short     %s\n", carriedEffect(view))
	}
}

func (a *app) offlineWitnessListCommand() *cobra.Command {
	var f chainFlags
	cmd := &cobra.Command{
		Use:   "list [--transfer-file PATH]",
		Short: "List the signing requests in the transfer file and which are signed",
		Long: `List the witness files in the transfer file. The transaction id and what the
transaction does are worked out from the transaction; the name of the request and of
the key are the word of whoever made it. "signed" means that the witness verifies
over that transaction with the key that the request names; whether it is one of your
transactions is decided by spo offline witness import. A request that is damaged, for
another network, or there twice is REFUSED, with the reason.

It needs no key and no workspace password.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec := envSpec{flags: &f, config: true, local: true, needs: []Need{CapBundle, CapTxView, CapTxID, CapClock}}
			return a.withEnv(cmd, spec, func(ctx context.Context, _ *session, env *Env, o WireOptions) error {
				uc, err := a.carriedWitnesses(env, o)
				if err != nil {
					return err
				}
				all, err := uc.Run(ctx)
				if err != nil {
					return err
				}
				w := a.d.Out
				open, signed := 0, 0
				for _, c := range all {
					a.printCarried(ctx, w, env, c)
					if c.Err == nil && c.Signed {
						signed++
					} else if c.Err == nil {
						open++
					}
				}
				if len(all) == 0 {
					fmt.Fprintf(w, "No signing request is in %s.\n", o.TransferFile)
				}
				if open > 0 {
					fmt.Fprintln(w, "On the computer with the key: spo offline witness sign [REQUEST] --key NAME (POOL.node for a cold key)")
				}
				if signed > 0 {
					fmt.Fprintln(w, "On the computer that asked: spo offline witness import")
				}
				return nil
			})
		},
	}
	addChainFlags(cmd, &f, false)
	addTransferFlag(cmd, &f.transfer)
	return cmd
}

func (a *app) offlineWitnessSignCommand() *cobra.Command {
	var f chainFlags
	var key string
	cmd := &cobra.Command{
		Use:   "sign [request] --key NAME [--transfer-file PATH]",
		Short: "Sign a request in the transfer file, after reading what it does",
		Long: `Decode the transaction of <request> (spo offline witness list; not needed when only
one is open), show it in full with the warnings that begin with BEFORE YOU SIGN, and
sign it with the stored key NAME when you answer yes (default No). The witness goes
into the transfer file, in the place of the request.

It is what spo pool witness sign does with a file, with the same checks: the window
must be open, the key must be the one that is asked for, the network must be this
workspace's, and a body that cannot be shown in full is refused. No flag answers the
question. The cold key of a pool signs only when you name it: --key POOL.node. This is
its way to sign for another computer: it never signs over a session.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if key == "" {
				return errors.New("--key NAME is required: the stored staking key that signs, POOL.node for the cold key of a pool, or the name of the paying key")
			}
			which := ""
			if len(args) > 0 {
				which = args[0]
			}
			spec := envSpec{flags: &f, config: true, needs: []Need{CapBundle, CapSigners, CapGenesis, CapTip, CapClock, CapTxView, CapTxID}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, o WireOptions) error {
				list, err := a.carriedWitnesses(env, o)
				if err != nil {
					return err
				}
				magic, err := networkMagic(o)
				if err != nil {
					return err
				}
				var owned party.OwnedKeys
				if keys, err := loadStoreKeys(ctx, s.Store); err == nil {
					owned = keys.Owned()
				}
				if env.Canonicalizer != nil {
					a.noteDevice()
				}
				mismatch := false
				c, err := airgap.SignCarried{List: list, Bundle: env.Bundle, Clock: env.Clock, Sign: func(ctx context.Context, file []byte) ([]byte, error) {
					// The scripts beside the body are compared with the wallets of this
					// workspace: the signature does not cover them (SPO-Xparty-SEC-303).
					res, err := poolops.SignWitnessFile{Store: s.Store, Tip: env.Tip, Clock: env.Clock, Viewer: env.TxViewer, TxIDs: env.TxIDs, Signers: env.Signers,
						Approver: terminalApprover{a: a, owned: owned, shared: loadOwnScripts(ctx, s.Store), inputs: env.OwnUtxos, store: s.Store, env: env}, NetworkMagic: magic}.Run(ctx, poolops.SignRequest{File: file, Key: key})
					mismatch = res.NameMismatch
					return res.File, err
				}}.Run(ctx, which)
				if errors.Is(err, poolops.ErrSigningNotApproved) {
					return fmt.Errorf("%w: nothing was signed and %s is unchanged", err, o.TransferFile)
				}
				if errors.Is(err, airgap.ErrWhichRequest) || errors.Is(err, airgap.ErrNoRequest) {
					return fmt.Errorf("%w. See: spo offline witness list", err)
				}
				if err != nil {
					return err
				}
				if mismatch {
					fmt.Fprintf(a.d.Err, "Warning: it was requested for a key with another name than %s; the verification key matched, so it was signed.\n", key)
				}
				fmt.Fprintf(a.d.Out, "Signed. %s now holds your witness for transaction %s.\nCarry it back to the computer that asked, there: spo offline witness import\n", o.TransferFile, c.TxID)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "the stored staking key that signs (NAME or NAME.staking), POOL.node for the cold key of a pool, or the name of the paying key")
	addChainFlags(cmd, &f, false)
	addTransferFlag(cmd, &f.transfer)
	return cmd
}

// take imports one signed witness into the collection that it is for. The request
// names the collection; that name is looked up here, and then the id, the whole
// transaction, the slot and its key are compared with what is stored.
func (k carrier) take(ctx context.Context, c airgap.CarriedWitness, overwrite bool) (already bool, err error) {
	claimed, standalone := c.Request.PoolFile, false
	switch c.Request.Type {
	case signing.PoolRegistration, signing.PoolReRegistration:
	case signing.GenericTransaction:
		claimed, standalone = c.Request.PoolMetaTicker, true
	default:
		return false, fmt.Errorf("%w: type %q", pool.ErrCollectionMismatch, string(c.Request.Type))
	}
	name, err := poolArg(claimed)
	if err != nil {
		return false, err
	}
	coll, isStandalone, found, err := k.collection(ctx, name)
	if err != nil {
		return false, err
	}
	if !found || isStandalone != standalone {
		return false, fmt.Errorf("%w that it says it is for: %q", multisig.ErrNoCollection, name)
	}
	if c.TxID != coll.Body.ID {
		return false, fmt.Errorf("%w: it signs transaction %s, and %s waits for %s", pool.ErrCollectionMismatch, c.TxID, name, coll.Body.ID)
	}
	if standalone {
		res, err := k.c.ImportWitness(ctx, name, c.File, overwrite)
		return res.Unchanged, err
	}
	res, err := poolops.ImportWitness{Store: k.r.s.Store, Tip: k.r.env.Tip, TxIDs: k.r.env.TxIDs}.Run(ctx, poolops.ImportRequest{Pool: name, File: c.File, Overwrite: overwrite})
	return res.Unchanged, err
}

func (a *app) offlineWitnessImportCommand() *cobra.Command {
	var f chainFlags
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "import [name...] [--overwrite] [--transfer-file PATH]",
		Short: "Take the signed requests of the transfer file into their transactions",
		Long: `Take every signed request in the transfer file, or only those for <name> (a pool or
the NAME of --collect), into the transaction it was made for. Each is checked first:
the witness must verify over the transaction that is stored here, byte for byte the
one in the request, with the key of its slot. A request for another transaction, for
an unknown one, for another network, or one that is there twice is refused, stays in
the transfer file, and stops none of the others.

A signature that is taken in leaves the transfer file. A slot that already holds
another signature is replaced only with --overwrite. The requests carry no
authenticated sender: what is trusted is the signature.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := envSpec{flags: &f, config: true, needs: []Need{CapBundle, CapClock, CapTxID, CapTxView, CapGenesis, CapTip}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, o WireOptions) error {
				k, err := a.carrier(s, env, o)
				if err != nil {
					return err
				}
				list, err := a.carriedWitnesses(env, o)
				if err != nil {
					return err
				}
				nameOf := func(c airgap.CarriedWitness) string {
					if c.Request.Type == signing.GenericTransaction {
						return c.Request.PoolMetaTicker
					}
					return c.Request.PoolFile
				}
				res, err := airgap.ImportCarried{List: list, Bundle: env.Bundle, Clock: env.Clock, Import: func(ctx context.Context, c airgap.CarriedWitness) (bool, error) {
					return k.take(ctx, c, overwrite)
				}}.Run(ctx, func(c airgap.CarriedWitness) bool { return len(args) == 0 || slices.Contains(args, nameOf(c)) })
				w := a.d.Out
				var touched []string
				for _, r := range res {
					switch {
					case r.Err != nil:
						fmt.Fprintf(w, "REFUSED  %s: %s\n", safeText(r.Carried.Key), shown(r.Err.Error()))
						if errors.Is(r.Err, signing.ErrSlotFilled) {
							fmt.Fprintln(w, "         pass --overwrite to replace the signature that is there")
						}
						continue
					case r.Already:
						fmt.Fprintf(w, "The signature of %s for %s was in already.\n", safeText(r.Carried.Request.SigningName), nameOf(r.Carried))
					default:
						fmt.Fprintf(w, "Imported the signature of %s for %s: it verifies against the stored transaction %s and the slot's key.\n",
							safeText(r.Carried.Request.SigningName), nameOf(r.Carried), r.Carried.TxID)
					}
					if n := nameOf(r.Carried); !slices.Contains(touched, n) {
						touched = append(touched, n)
					}
				}
				for _, name := range touched {
					coll, standalone, found, cerr := k.collection(ctx, name)
					if cerr != nil || !found {
						continue
					}
					cols, _ := geometry(a.term)
					fmt.Fprintf(w, "%s\n", name)
					printSignatures(w, signaturesOf(ctx, s.Store, env, coll), cols)
					switch {
					case len(coll.Missing()) > 0:
						fmt.Fprintf(w, "%s still misses: %s\n", name, missingText(coll))
					case standalone:
						if coll.Enough() && coll.Unsigned() > 0 {
							fmt.Fprintf(w, "%s: %s Send it: spo tx witness send %s\n", name, completeText(coll), name)
							continue
						}
						fmt.Fprintf(w, "Every slot of %s is signed. Send it: spo tx witness send %s\n", name, name)
					default:
						fmt.Fprintf(w, "Every slot of %s is signed. Send it: spo pool register %s %s\n", name, name, shown(coll.PayName))
					}
				}
				if len(res) == 0 && err == nil {
					fmt.Fprintf(w, "No signed request is in %s.\n", o.TransferFile)
				}
				if errors.Is(err, airgap.ErrCarriedIncomplete) {
					return &explained{msg: airgap.ErrCarriedIncomplete.Error() + ": the reasons are above. They stay in the transfer file; remove its attached files with: spo offline clear files", err: err}
				}
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace a signature that a slot already holds")
	addChainFlags(cmd, &f, false)
	addTransferFlag(cmd, &f.transfer)
	return cmd
}

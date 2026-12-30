package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/mochipool/workbench/spo/internal/domain/effect"
	"github.com/mochipool/workbench/spo/internal/ports"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/poolops"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

// mainnetMagic is the network magic of mainnet.
const mainnetMagic = 764824073

// networkMagic is the magic of the workspace's network (preset: "mainnet" or
// the decimal testnet magic).
func networkMagic(o WireOptions) (uint32, error) {
	if o.Preset.Magic == "mainnet" {
		return mainnetMagic, nil
	}
	m, err := strconv.ParseUint(o.Preset.Magic, 10, 32)
	if err != nil || m == 0 {
		return 0, fmt.Errorf("the workspace has no known network magic (%q): create it with spo init --network <name>", o.Preset.Magic)
	}
	return uint32(m), nil
}

// terminalApprover shows a signer the decoded body and asks, default No. No
// flag answers it: a witness is never made for a body that was not shown.
type terminalApprover struct {
	a      *app
	owned  party.OwnedKeys
	shared ownScripts
	// inputs is this device's own chain provider, nil when it has none.
	inputs chainport.UtxoResolver
	store  ports.NamedStore
	env    *Env
}

// spec: SPO-Xparty-SEC-201, SPO-Xparty-SEC-303, SPO-Xparty-SEC-862
func (t terminalApprover) ApproveSigning(ctx context.Context, ask reviewport.SigningAsk) (bool, error) {
	cols, _ := geometry(t.a.term)
	w := t.a.d.Out
	spent := readSpent(ctx, t.inputs, ask.View.Inputs)
	spent.shared, spent.scripts = t.shared, ask.Scripts
	f := alertFacts{view: ask.View, aux: ask.Aux, scripts: ask.Scripts, role: ask.Role, key: ask.Key, owned: t.owned, shared: t.shared, spent: &spent}
	alerts := fileReview{alertFacts: f, parts: ask.Parts}.alerts()
	printAlerts(w, alerts, cols)
	// what somebody chose is quoted, as in the party review
	printTxView(w, quotedView(ask.View), viewClaims(ctx, ask.View))
	printFileParts(w, ask.View, ask.Parts)
	if ask.Aux != nil {
		fmt.Fprintf(w, "Metadata  (%d label(s))\n", len(ask.Aux.Labels))
		for _, l := range ask.Aux.Labels {
			fmt.Fprintf(w, "  label %d  %s\n", l.Label, escapeUnsafe(l.Value))
			for _, m := range l.Messages {
				fmt.Fprintf(w, "    message  %s\n", safeText(m))
			}
		}
		fmt.Fprintln(w)
	}
	b := loadNames(ctx, t.store, t.env).describeFor(ctx, ask.View, ownOutput(t.owned, t.shared))
	b.sigs = effect.Signatures{Partial: true, Lines: []effect.Signature{{Who: safePlain(ask.Slot), As: roleWords(ask.Role), Note: "not given yet"}}}
	b.print(w, cols)
	fmt.Fprintln(w, "Whoever made the file sees which other signatures are in: a file cannot say.")
	// again, where the answer is given: a long body has moved the top out of sight
	if l := alertLine(alerts); l != "" {
		for _, l := range layout("!! ", "   ", l, max(cols, minCols)) {
			fmt.Fprintln(w, l)
		}
	}
	fmt.Fprintf(t.a.d.Out, "You are asked to sign this as %q.\n", ask.Slot)
	ans, err := t.a.term.ReadLine(ctx, "Sign this transaction? [y/N] ")
	if errors.Is(err, ErrNoTerminal) {
		return false, errors.New("no terminal to ask on: a transaction is never signed unseen, and no flag answers this question")
	}
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(ans)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

func (a *app) witnessSignCommand() *cobra.Command {
	var (
		key string
		cf  chainFlags
	)
	cmd := &cobra.Command{
		Use:   "sign <file> --key NAME",
		Short: "Sign a witness transfer file with the stored key it asks for (on the signer's machine)",
		Long: `Decode the transaction in the witness transfer file <file>, show it in full and
sign it with the stored staking key NAME (".staking" is added) when you answer
yes (default No). The file is rewritten in place with the witness and the date;
send it back to the pool operator, who imports it with: spo pool witness import.

The file is not trusted: the window (ttl) must be open, the key must be the one
the witness was requested for, the network must be this workspace's, and a body
with parts that cannot be shown in full (datums, reference inputs, a mint without
the script of its policy, a script that nothing explains) is refused. Your own chain
provider, when this workspace has one, is asked whose money the inputs are; offline
the review says that this was not resolved. Nothing else but the file and your own
keys is used, and no flag answers the question: a transaction is never signed unseen.
A key on a hardware wallet signs through the device.

The cold key of a pool signs only a file that asks for it, and only when you name
it: --key POOL.node. So do a DRep key (NAME.drep), the committee keys (NAME.cc-cold,
NAME.cc-hot) and a policy key (POLICY.policy), and each only a transaction that has
a certificate, a vote or a mint which needs it. A file that asks for the paying key
is signed with --key PAYER.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if key == "" {
				return errors.New("--key NAME is required: the stored staking key that signs, the name of the paying key, or NAME.node, NAME.drep, NAME.cc-cold, NAME.cc-hot or NAME.policy")
			}
			spec := envSpec{flags: &cf, config: true, needs: []Need{CapSigners, CapGenesis, CapTip, CapClock, CapTxView, CapTxID}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, o WireOptions) error {
				path := args[0]
				if _, err := os.Stat(path); err != nil {
					if alt := poolops.WitnessFileName(path); alt != path {
						if _, err2 := os.Stat(alt); err2 == nil {
							path = alt
						}
					}
				}
				st, err := os.Stat(path)
				if err != nil {
					return err
				}
				if !st.Mode().IsRegular() || st.Size() > maxWitnessFile {
					return fmt.Errorf("%s is not a regular file of at most %d bytes", path, maxWitnessFile)
				}
				b, err := os.ReadFile(path)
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
				uc := poolops.SignWitnessFile{Store: s.Store, Tip: env.Tip, Clock: env.Clock, Viewer: env.TxViewer, TxIDs: env.TxIDs,
					Signers: env.Signers, Approver: terminalApprover{a: a, owned: owned, shared: loadOwnScripts(ctx, s.Store), inputs: env.OwnUtxos, store: s.Store, env: env}, NetworkMagic: magic}
				if env.Canonicalizer != nil {
					a.noteDevice()
				}
				res, err := uc.Run(ctx, poolops.SignRequest{File: b, Key: key})
				if err != nil {
					if errors.Is(err, poolops.ErrSigningNotApproved) {
						return fmt.Errorf("%w: nothing was signed and %s is unchanged", err, path)
					}
					return err
				}
				if res.NameMismatch {
					fmt.Fprintf(a.d.Err, "Warning: the file was requested for a key with another name than %s; the verification key matched, so it was signed.\n", key)
				}
				if err := writeInPlace(path, res.File); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Signed. %s now holds your witness (checked against the window at slot %d). %s\n", path, res.Tip, sendBack(res.View))
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "the stored staking key that signs (NAME or NAME.staking), the name of the paying key, or the key with its ending: POOL.node, NAME.drep, NAME.cc-cold, NAME.cc-hot, POLICY.policy")
	addChainFlags(cmd, &cf, false)
	return cmd
}

// writeInPlace replaces a file with data: written beside it and renamed, so a
// failure leaves the original.
func writeInPlace(path string, data []byte) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".witness-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (a *app) witnessInfoCommand() *cobra.Command {
	var watch bool
	var cf chainFlags
	cmd := &cobra.Command{
		Use:   "info <pool>",
		Short: "Report the witness collection of a pool: state, window and which slots are signed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := envSpec{flags: &cf, config: true, needs: []Need{CapGenesis, CapTip, CapTxID, CapClock}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				res, err := poolops.WitnessInfo{Store: s.Store, Tip: env.Tip, TxIDs: env.TxIDs}.Run(ctx, args[0])
				w := a.d.Out
				if res.Present {
					fmt.Fprintf(w, "Witness collection %d (%s) for %s\n  paid by      %s\n  valid until  %s (now slot %d)\n  state        %s\n",
						res.ID, res.Type, res.Ticker, res.PayName, validText(res.TTL, env.slotTime(ctx, res.TTL), env.Clock.Now()), res.Tip, res.State)
					if res.MetadataFiles != "" {
						fmt.Fprintf(w, "  metadata     %s\n", res.MetadataFiles)
					}
					for _, sl := range res.Slots {
						if sl.Ready {
							fmt.Fprintf(w, "    signed     %s\n", sl.Name)
						} else {
							fmt.Fprintf(w, "    open       %s  (witness file %s)\n", sl.Name, sl.FileName)
						}
					}
				}
				if err != nil {
					return err
				}
				if !res.Present {
					fmt.Fprintln(w, "No witness collection is open.")
					return nil
				}
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				ref := signing.Ref{Kind: signing.KindPool, Name: name}
				c, err := loadCollection(ctx, s.Store, env.TxIDs, ref)
				if err != nil {
					return err
				}
				sigs := signaturesOf(ctx, s.Store, env, c)
				cols, _ := geometry(a.term)
				printSignatures(w, sigs, cols)
				if watch && !sigs.Complete() {
					fmt.Fprintln(w, "Waiting for signatures. Ctrl-C ends the watch and changes nothing.")
					return a.watchSignatures(ctx, s, env, ref, sigs)
				}
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&watch, "watch", false, "stay, and show the signatures again as each comes in")
	addChainFlags(cmd, &cf, false)
	return cmd
}

func (a *app) witnessExportCommand() *cobra.Command {
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "export <pool> <slot> <file>",
		Short: "Write the witness transfer file of an open slot, for its signer to sign",
		Long: `Write the witness transfer file of <slot> to <file>. <slot> is an owner (NAME or
NAME.staking), the payer, or POOL.node: the pool's cold key on a computer without a
network. The file holds the whole unsigned transaction and no secret.

Its signer runs spo pool witness sign FILE --key NAME (POOL.node for the cold key),
reads what is shown, answers, and gives the file back: spo pool witness import.
Look again with spo pool witness info POOL.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.withEnv(cmd, envSpec{config: true, needs: []Need{CapTxID, CapClock}}, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				slot, b, err := poolops.ExportWitness{Store: s.Store, TxIDs: env.TxIDs, Clock: env.Clock}.Run(ctx, name, args[1])
				if err != nil {
					return err
				}
				if err := writeNew(args[2], b, overwrite); err != nil {
					return err
				}
				key := strings.TrimSuffix(slot.Name, ".staking")
				fmt.Fprintf(a.d.Out, "Wrote what %s is to sign to %s. It holds no secret.\nThere: spo pool witness sign %s --key %s\nBack here: spo pool witness import %s FILE\n", slot.Name, args[2], filepath.Base(args[2]), key, name)
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace the file")
	return cmd
}

func (a *app) witnessAssignCommand() *cobra.Command {
	var cf chainFlags
	cmd := &cobra.Command{
		Use:   "assign <pool> <owner> <party|external>",
		Short: "Change who is asked for the open signature of an owner",
		Long: `Give the open slot of <owner> in the pool's witness collection to the enrolled
party <party> (spo party list), or to "external": anybody else, whose signature
comes back as a witness file. The signature is made by the owner's key whoever is
asked, so the transaction and the signatures collected so far stay as they are.

A party that was sent the request already is told that it is withdrawn, and an
answer of it that is still under way has no effect. The change is written to the
pool descriptor too, and to the log (spo party events). A slot that is signed
cannot be given away, nor can the slot of the cold key or of the payer.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, &cf, []Need{CapTxID, CapTip, CapGenesis, CapClock}, func(ctx context.Context, r *partyRun) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				c, err := r.coordinator()
				if err != nil {
					return err
				}
				slot := poolops.SlotWord(args[1])
				res, err := c.Assign(ctx, multisig.CollectionRef{Kind: multisig.KindPool, Name: name}, slot, args[2])
				switch {
				case errors.Is(err, multisig.ErrNotAssignable), errors.Is(err, signing.ErrUnknownSlot):
					return &explained{msg: err.Error() + "\nThe open slots: spo pool witness status " + name, err: err}
				case err != nil:
					return err
				}
				w := a.d.Out
				who := "external"
				if res.To != (party.Fingerprint{}) {
					who = r.partyLabel(ctx, res.To)
				}
				if res.Unchanged {
					fmt.Fprintf(w, "%s is already with %s: nothing changed.\n", res.Slot, who)
					return nil
				}
				fmt.Fprintf(w, "%s is now with %s. The transaction and the signatures collected so far stay.\n", res.Slot, who)
				if res.Withdrawn {
					fmt.Fprintf(w, "%s was asked before: a word that the request is withdrawn waits in the outbox (spo outbox).\n", r.partyLabel(ctx, res.From))
				}
				if res.To == (party.Fingerprint{}) {
					fmt.Fprintf(w, "Next: its witness file, signed and brought back: spo pool witness import %s FILE (its name: spo pool witness info %s)\n", name, name)
				} else {
					fmt.Fprintf(w, "Next: spo party request queue %s\n", name)
				}
				return nil
			})
		},
	}
	addChainFlags(cmd, &cf, false)
	return cmd
}

func (a *app) witnessClearCommand() *cobra.Command {
	var (
		yes bool
		cf  chainFlags
	)
	cmd := &cobra.Command{
		Use:   "clear <pool> [--yes]",
		Short: "Discard the open witness collection of a pool",
		Long: `Remove the witness collection from the pool's descriptor, after asking (default
No). The collected witnesses are lost; witness transfer files on disk are not
touched. Do this when the window is over or the registration should start again.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := envSpec{flags: &cf, config: true, needs: []Need{CapTxID}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				ok, err := a.confirm(ctx, "Delete the witness collection of "+args[0]+"? The witnesses collected so far are lost.", yes)
				if err != nil {
					return err
				}
				res, err := poolops.ClearWitnesses{Store: s.Store, TxIDs: env.TxIDs}.Run(ctx, poolops.ClearRequest{Pool: args[0], Confirmed: ok})
				if err != nil {
					return err
				}
				switch {
				case !res.Present:
					fmt.Fprintln(a.d.Out, "No witness collection is open: nothing to clear.")
				case res.Cleared:
					fmt.Fprintln(a.d.Out, "Cleared the witness collection.")
				default:
					fmt.Fprintln(a.d.Out, "Not cleared: the collection is unchanged.")
				}
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "answer yes to the question")
	addChainFlags(cmd, &cf, false)
	return cmd
}

// ---- BLS ---------------------------------------------------------------------

// blsMainnetWhy is the reason a BLS key is refused on mainnet: upstream ships
// 04f only in its testnet tree, and the key is needed by 05a only from
// protocol version 12 (SPO-04f, SPO-Pfiles-OUT-016).
const blsMainnetWhy = "upstream's 04f_genBLSKeys exists only in its testnet tree and the BLS key is needed in a pool registration certificate only from protocol version 12, which mainnet has not reached; refusing to make one for mainnet"

func (a *app) poolBLSCommand() *cobra.Command {
	var cf chainFlags
	bls := &cobra.Command{Use: "bls", Short: "Pool BLS keys (testnet only)"}
	bls.AddCommand(&cobra.Command{
		Use:   "generate <pool>",
		Short: "Generate the BLS key pair a pool registration needs from protocol version 12 (testnet only)",
		Long: `Generate the pool's BLS12-381 key pair into the workspace; the signing key is
sealed and never shown. It is refused on mainnet: ` + blsMainnetWhy + `.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o, _, err := a.wireOptions(cmd, &cf, true)
			if err != nil {
				return err
			}
			if o.Config.Network == "mainnet" {
				return errors.New(blsMainnetWhy)
			}
			spec := envSpec{flags: &cf, config: true, needs: []Need{CapBLSKeys}}
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, _ WireOptions) error {
				name, err := poolArg(args[0])
				if err != nil {
					return err
				}
				res, err := poolops.GenerateBLSKeys{Store: s.Store, KeyGen: env.BLSKeys}.Run(ctx, poolops.GenerateBLSKeysRequest{Pool: name})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Generated the BLS keys of pool %s.\n%s\n", res.Pool, res.VKey)
				return nil
			})
		},
	})
	return bls
}

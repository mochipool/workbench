package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/app/wallet"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// terminalConfirmer implements txport.Confirmer on the Terminal: it shows
// the summary the use case provides and asks, default No.
type terminalConfirmer struct {
	a     *app
	store ports.NamedStore
	env   *Env
}

func (c terminalConfirmer) Confirm(ctx context.Context, sum txport.TxSummary) (bool, error) {
	if sum.Kind == "" || sum.Kind == "payment" {
		printTxSummary(c.a.d.Out, sum, summaryClaims(ctx, sum))
	} else {
		printStakeSummary(c.a.d.Out, sum, summaryClaims(ctx, sum))
	}
	c.a.printSummaryBoard(ctx, c.store, c.env, sum)
	ans, err := c.a.term.ReadLine(ctx, "Sign and "+routeVerb(sum.Route)+" this transaction? [y/N] ")
	if errors.Is(err, ErrNoTerminal) {
		return false, errors.New("no terminal to ask on; pass --yes to approve without asking")
	}
	if err != nil {
		return false, err
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	return ans == "y" || ans == "yes", nil
}

// assetText is policy id and hex name, as `policy.name`.
func assetText(a chain.AssetID) string {
	name := fmt.Sprintf("%x", a.Policy[:])
	if len(a.Name) > 0 {
		name += fmt.Sprintf(".%x", a.Name)
	}
	return name
}

func routeVerb(route string) string {
	switch route {
	case "queue":
		return "queue"
	case txflow.RouteCollect:
		return "collect the other signatures of"
	}
	return "submit"
}

func lovelaceText(l chain.Lovelace) string {
	return fmt.Sprintf("%d.%06d ADA (%d lovelace)", uint64(l)/1_000_000, uint64(l)%1_000_000, uint64(l))
}

// amountText gives a bare number of an amount its unit: it is lovelace. Words
// (all, min) and asset amounts stay as they were typed.
//
// spec: SPO-Xconfirm-OUT-887
func amountText(s string) string {
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return lovelaceText(chain.Lovelace(n))
	}
	return s
}

// printTxSummary writes what a payment does. It holds names, addresses,
// amounts and the transaction id, and no key material.
func printTxSummary(w io.Writer, s txport.TxSummary, claims ...*tokenClaims) {
	tc := claimOf(claims)
	fmt.Fprintf(w, "\nPayment\n")
	if s.SourceAddr != "" {
		fmt.Fprintf(w, "  from         %s (%s)\n", shownAny(s.Source), shownAny(s.SourceAddr))
	} else {
		fmt.Fprintf(w, "  from         %s\n", shownAny(s.Source))
	}
	if s.DestAddr != "" && shownAny(s.DestAddr) != shownAny(s.Destination) {
		fmt.Fprintf(w, "  to           %s (%s)\n", shownAny(s.Destination), shownAny(s.DestAddr))
	} else {
		fmt.Fprintf(w, "  to           %s\n", shownAny(s.Destination))
	}
	fmt.Fprintf(w, "  amount       %s\n", amountText(shownAny(s.Amount)))
	fmt.Fprintf(w, "  inputs       %d\n", s.Inputs)
	for i, o := range s.Outputs {
		var label string
		switch {
		case s.DestAddr != "" && o.Address == s.DestAddr:
			label = "to destination"
		case s.DestAddr != "":
			label = "change"
		case i == 0:
			label = "to destination"
		default:
			label = "change"
		}
		fmt.Fprintf(w, "  %-14s %s  %s\n", label, shownAny(o.Address), lovelaceText(o.Lovelace))
		for _, as := range o.Assets {
			fmt.Fprintf(w, "  %-14s   + %d %s\n", "", as.Quantity, assetText(as.Asset))
			tc.under(w, "                     ", as.Asset, as.Quantity, false)
		}
	}
	tc.printNote(w)
	fmt.Fprintf(w, "  fee          %s\n", lovelaceText(s.Fee))
	printWarnings(w, s)
	fmt.Fprintf(w, "  valid until  slot %d\n", s.TTL)
	for _, m := range s.Message {
		fmt.Fprintf(w, "  message      %s\n", shownAny(m))
	}
	if s.Size > 0 {
		fmt.Fprintf(w, "  size         %d bytes\n", s.Size)
	}
	fmt.Fprintf(w, "  tx id        %s\n", shownAny(s.TxID))
	if s.Route != "" {
		fmt.Fprintf(w, "  route        %s\n", shownAny(s.Route))
	}
	fmt.Fprintln(w)
}

// printWarnings writes the warnings of the pipeline, one line each
// (SPO-Xchain-PR-991, SPO-Xledger-OUT-997).
func printWarnings(w io.Writer, s txport.TxSummary) {
	for _, x := range s.Warnings {
		fmt.Fprintf(w, "  WARNING      %s\n", shown(x))
	}
}

func (a *app) walletCommand() *cobra.Command {
	w := &cobra.Command{Use: "wallet", Short: "Payment wallets"}
	var (
		messages []string
		yes      bool
		flags    chainFlags
		extra    extraFlags
		collect  string
	)
	send := &cobra.Command{
		Use:   "send <from> <to> <amount> [--message TEXT]... [--collect NAME] [--yes] [--transfer-file PATH]",
		Short: "Send lovelace (and every asset of the source) from a stored wallet",
		Long: `Build, sign and send a payment. <from> names a stored wallet; <to> is a stored
address name or a payment address; <amount> is a number of lovelace, ALL or
ALLFUNDS (everything), or MIN (the least the destination can take). Every UTxO
of the source is spent; the change returns to it.

The summary is shown and you are asked before anything is signed; the default
answer is No. --yes approves without asking (the summary is still printed).

Offline mode reads the UTxOs and the protocol parameters from the offline
transfer file (--transfer-file, default ` + TransferFileName + ` in the workspace directory)
and appends the signed transaction to it for an online machine to submit.
Light mode submits through the chain provider. --message adds a CIP-20 line
(at most 64 bytes; repeatable).

The extra parameters of upstream's script are flags: --metadata-file FILE
(.json or .cbor, repeatable), --encrypt-messages (CIP-83; the passphrase is asked
for without echo or read from --message-passphrase-fd N), --utxo-limit N,
--only-utxo-with-asset ID, --skip-utxo-with-asset ID and --input TXHASH#IX.

--collect NAME keeps the transaction instead of sending it, for a paying key
on another computer whose public half is stored here: that computer signs a witness
file, and spo tx witness send NAME sends.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec := envSpec{flags: &flags, config: true, extras: &extra, needs: []Need{
				CapSigners, CapGenesis, CapTip, CapParams, CapUtxos,
				CapAddress, CapMinOut, CapFees, CapBodies, CapAssemble,
				OneOf(CapSubmit, CapQueue),
			}}
			spec = collectSpec(spec, collect)
			return a.withEnv(cmd, spec, func(ctx context.Context, s *session, env *Env, o WireOptions) error {
				uc := a.sendLovelaces(s, env, yes)
				uc.Collect = a.collector(s, env, o, collect)
				req := wallet.SendRequest{Source: args[0], Destination: args[1], Amount: args[2], Message: messages, Extras: extra.ex, Passphrase: extra.pass}
				res, err := uc.Run(ctx, req)
				if err != nil {
					if errors.Is(err, wallet.ErrDeclined) {
						return fmt.Errorf("%w: nothing was signed, submitted or queued", err)
					}
					return noKeyHint(err, collect)
				}
				if res.ApprovalSkipped {
					sum := txport.TxSummary{
						Kind: "payment", Source: args[0], Destination: res.Destination, Amount: req.Amount,
						Inputs: res.Inputs, Outputs: res.Outputs, Fee: res.Fee, TTL: res.TTL, Message: messages,
						Size: res.Size, TxID: res.TxID, Route: collectRoute(res.Collecting, res.Queued),
					}
					printTxSummary(a.d.Out, sum, summaryClaims(ctx, sum))
				}
				switch {
				case res.Submitted:
					fmt.Fprintf(a.d.Out, "Submitted transaction %s through %s.\n", res.TxID, env.Source(CapSubmit))
				case res.Queued:
					fmt.Fprintf(a.d.Out, "Queued transaction %s in %s. Submit it from an online machine.\n", res.TxID, o.TransferFile)
				}
				return nil
			})
		},
	}
	send.Flags().StringArrayVar(&messages, "message", nil, "CIP-20 message line, at most 64 bytes (repeatable)")
	send.Flags().BoolVar(&yes, "yes", false, "approve without asking (the summary is still printed)")
	extra.add(send, &messages, extraSend)
	send.Flags().StringVar(&collect, "collect", "", collectHelp)
	addSubmitFlags(send, &flags, true)
	w.AddCommand(a.walletNewCommand(), send, a.walletSendAssetsCommand(), a.claimRewardsCommand(), a.walletExportKeyCommand(), a.importPublicKeyCommand(walletKeyNoun), a.walletSharedCommand(), a.renameCommand(identity.OwnerWallet, "wallet"), a.mergeCommand(identity.OwnerWallet, "wallet"))
	return w
}

// sendLovelaces is the payment use case wired from the Env: the one
// `wallet send` and `poll submit` share. Exactly one of the submitter and the
// queue is set (a mode that has a provider submits). A hardware payer is
// brought to the device's body form by the canonicalizer; an ADA Handle
// destination is resolved by the handles resolver.
func (a *app) sendLovelaces(s *session, env *Env, yes bool) wallet.SendLovelaces {
	uc := wallet.SendLovelaces{
		Store: s.Store, Signers: env.Signers, Utxos: env.Utxos, Params: env.Params, Tip: env.Tip,
		Addresses: env.AddressInspector, Min: env.MinOutputCalculator, Fees: env.FeeEstimator,
		Bodies: env.TxBodyBuilder, Assembler: env.TxAssembler, Confirmer: terminalConfirmer{a, s.Store, env},
		Submitter: env.Submitter, Queue: env.Queue, NetworkID: env.NetworkID,
		Files: env.MetadataFiles, Encrypter: env.MsgEncrypter,
		Canonicalizer: env.Canonicalizer, Viewer: env.TxViewer, Handles: env.Handles,
	}
	if env.Submitter != nil && env.Queue != nil {
		uc.Queue = nil
	}
	if yes {
		uc.Approval = wallet.ApprovalSkip
	}
	return uc
}

// noKeyHint adds the way of --collect to a refusal for a missing signing key.
func noKeyHint(err error, collect string) error {
	if collect == "" && errors.Is(err, wallet.ErrNoSigningKey) {
		return &explained{msg: err.Error() + "\n" + collectHint, err: err}
	}
	return err
}

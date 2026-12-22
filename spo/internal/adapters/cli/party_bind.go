package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/ownproof"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
)

// The wallet proof of this device: a payment or stake key signs "this device is
// mine from T1 until T2", and a peer checks that signature when it enrolls the
// device or accepts its rotation. This package names no signing port: the
// composition root gives it a proofsign.Service already holding the vault's
// signer (PartyKit.Signing).

// history is the role-history source of this workspace's key index.
func (r *partyRun) history() func(context.Context, identity.Ref) (custody.RoleHistory, bool, error) {
	idx := labels.NewIndex(r.s.Anchored)
	return func(ctx context.Context, id identity.Ref) (custody.RoleHistory, bool, error) {
		return keyport.RoleHistoryOf(ctx, idx, id)
	}
}

// networkID is the workspace's network id: 1 on mainnet, 0 on the test networks.
func (r *partyRun) networkID() int {
	if r.o.Preset.Magic == "mainnet" {
		return 1
	}
	return 0
}

// proofCheck is the evidence check of a peer's binding (SPO-Xparty-PRE-008):
// the pools named in scopes are checked against the registry in the
// transaction, this workspace's own pool ids here.
func (r *partyRun) proofCheck() parties.ProofCheck {
	return parties.ProofCheck{History: r.history(), Network: r.networkID(), PoolIDs: r.ownPoolIDs}
}

// ownPoolIDs is the pool ids of this workspace's own pools: for each pool owner,
// its pool id record (56 hex), its bech32 pool id record and the hash of its
// cold verification key, whichever it has. A pool kept here only by its id has
// no role history of its cold key, so this is what stops that key hash from
// being taken as a payment or stake key (SPO-Xwalletproof-SEC-075).
func (r *partyRun) ownPoolIDs(ctx context.Context) (map[[28]byte]bool, error) {
	names, err := labels.Named(r.s.Anchored).Names(ctx, identity.OwnerPool)
	if err != nil {
		return nil, err
	}
	out := map[[28]byte]bool{}
	err = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		get := func(name string, k ports.Kind) ([]byte, bool, error) {
			ref := ports.NamedRef{Name: name, Kind: k}
			if ref.Validate() != nil {
				return nil, false, nil
			}
			b, err := rd.Get(ref)
			if errors.Is(err, ports.ErrNotFound) {
				return nil, false, nil
			}
			return b, err == nil, err
		}
		for _, n := range names {
			if b, ok, err := get(n, ports.PoolIDFile); err != nil {
				return err
			} else if ok {
				if raw, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(raw) == 28 {
					out[[28]byte(raw)] = true
				}
			}
			if b, ok, err := get(n, ports.PoolIDBechFile); err != nil {
				return err
			} else if ok {
				if id, err := chain.ParsePoolBech32(strings.TrimSpace(string(b))); err == nil {
					out[[28]byte(id)] = true
				}
			}
			if b, ok, err := get(n, ports.NodeVKey); err != nil {
				return err
			} else if ok {
				if env, err := keyfile.ParseEnvelope(b); err == nil {
					if k32, err := env.Key32(); err == nil {
						out[[28]byte(txbuild.HashKey(k32))] = true
					}
				}
			}
		}
		return nil
	})
	return out, err
}

// knownPoolIDs is every pool id this workspace knows: its own and every pool
// named in the scope of an enrolled party.
func (r *partyRun) knownPoolIDs(ctx context.Context) (map[[28]byte]bool, error) {
	out, err := r.ownPoolIDs(ctx)
	if err != nil {
		return nil, err
	}
	err = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		ps, err := r.kit().Registry.List(rd)
		if err != nil {
			return err
		}
		for _, p := range ps {
			for _, s := range p.Scope.Pools {
				if id, err := chain.ParsePoolBech32(s); err == nil {
					out[[28]byte(id)] = true
				}
			}
		}
		return nil
	})
	return out, err
}

// signing is the proofsign use case of this workspace.
func (r *partyRun) signing() (proofsign.Service, error) {
	k := r.kit()
	if k.Signing == nil {
		return proofsign.Service{}, errors.New("this build cannot sign a wallet proof with a stored key")
	}
	return k.Signing(r.env.Clock, r.history()), nil
}

// self is the use case of this device's own binding: it needs the local identity.
func (r *partyRun) self(ctx context.Context) (ownproof.Service, error) {
	l, err := r.kit().Kit.Local(ctx)
	if err != nil {
		return ownproof.Service{}, partyIdentityErr(err)
	}
	fp := l.Identity().Fingerprint()
	l.Destroy()
	sign, _ := r.signing() // a command that signs with the vault checks it itself
	if sign.Clock == nil {
		sign = proofsign.Service{Clock: r.env.Clock, History: r.history()}
	}
	return ownproof.Service{Store: r.s.Store, Clock: r.env.Clock, Device: fp, Sign: sign, PoolIDs: r.knownPoolIDs}, nil
}

// readBindingFile reads a binding file of at most MaxBindingFileBytes, refusing
// a larger one before reading it all.
func readBindingFile(path string) (*parties.BindingEvidence, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, ownproof.MaxBindingFileBytes+1))
	if err != nil {
		return nil, err
	}
	st, key, err := ownproof.DecodeBindingFile(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &parties.BindingEvidence{Statement: st, Key: key}, nil
}

// printEvidence shows a binding as evidence next to the typed groups
// (SPO-Xparty-PR-007): the key hash, never the address bytes.
func printEvidence(w io.Writer, v parties.BindingView) {
	fmt.Fprintf(w, "  wallet binding (evidence; it does not replace the groups you type)\n    wallet key  %s\n    signed for  %s\n    valid       %s to %s\n",
		v.WalletKeyHex(), v.Part, v.FromTime().Format(time.DateTime+" MST"), v.UntilTime().Format(time.DateTime+" MST"))
	if len(v.Shared) > 0 {
		fmt.Fprintf(w, "    the same wallet key vouches for: %s\n", strings.Join(quoteAll(v.Shared), ", "))
	}
}

// decodeHexArg reads a hex argument of at most max bytes, the length checked
// before it is decoded.
func decodeHexArg(flag, s string, max int) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 2*max || len(s)%2 != 0 {
		return nil, fmt.Errorf("%s: want hex of 1 to %d bytes", flag, max)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%s: not hex", flag)
	}
	return b, nil
}

// walletFlags say which wallet key signs: a payment or stake key of the workspace
// by name, or an external wallet by --print then --import.
type walletFlags struct {
	key, role      string
	print, imp     bool
	wallet         string
	sign1, coseKey string
	lifetimeDays   int
}

func (f *walletFlags) add(cmd *cobra.Command) {
	f.addKey(cmd)
	cmd.Flags().IntVar(&f.lifetimeDays, "lifetime-days", 0, "how long the binding is valid, 1 to 180 days (default 90)")
}

// addKey is add without what only a binding has.
func (f *walletFlags) addKey(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.key, "key", "", "the name of a payment or stake key of this workspace, in the vault or on the hardware wallet")
	cmd.Flags().StringVar(&f.role, "role", "payment", "the role of --key: payment or stake")
	cmd.Flags().BoolVar(&f.print, "print", false, "print the statement for an external wallet to sign (CIP-30 signData) and keep the request for ten minutes")
	cmd.Flags().StringVar(&f.wallet, "wallet", "", "with --print: the external wallet's key hash (56 hex) or address (hex) to sign for")
	cmd.Flags().BoolVar(&f.imp, "import", false, "import the external wallet's answer to the request printed last")
	cmd.Flags().StringVar(&f.sign1, "sign1", "", "with --import: the COSE_Sign1 the wallet returned, hex")
	cmd.Flags().StringVar(&f.coseKey, "cose-key", "", "with --import: the COSE_Key the wallet returned, hex")
}

// mode checks that exactly one way is chosen and its flags are complete.
func (f *walletFlags) mode() (string, error) {
	n := 0
	for _, b := range []bool{f.key != "", f.print, f.imp} {
		if b {
			n++
		}
	}
	switch {
	case n != 1:
		return "", errors.New("choose one of --key NAME (a key of this workspace), --print --wallet HEX (an external wallet) or --import --sign1 HEX --cose-key HEX")
	case f.print && f.wallet == "":
		return "", errors.New("--print needs --wallet: the external wallet's key hash or address, hex")
	case !f.print && f.wallet != "":
		return "", errors.New("--wallet goes with --print")
	case f.imp && (f.sign1 == "" || f.coseKey == ""):
		return "", errors.New("--import needs --sign1 HEX and --cose-key HEX: the wallet's answer")
	case !f.imp && (f.sign1 != "" || f.coseKey != ""):
		return "", errors.New("--sign1 and --cose-key go with --import")
	case f.role != "payment" && f.role != "stake":
		return "", fmt.Errorf("--role %q: the wallet key is a payment or a stake key, never a cold key", f.role)
	case f.lifetimeDays < 0 || f.lifetimeDays > 180:
		return "", errors.New("--lifetime-days is 1 to 180 (0 is the default, 90)")
	case f.key != "":
		return "key", nil
	case f.print:
		return "print", nil
	}
	return "import", nil
}

func (f *walletFlags) lifetime() time.Duration { return time.Duration(f.lifetimeDays) * 24 * time.Hour }

// externalWallet reads --wallet: a 56-hex key hash, or an address in hex.
func (f *walletFlags) externalWallet() (proofsign.ExternalWallet, error) {
	b, err := decodeHexArg("--wallet", f.wallet, walletproof.MaxAddressBytes)
	if err != nil {
		return proofsign.ExternalWallet{}, err
	}
	if len(b) == walletproof.KeyHashSize {
		return proofsign.ExternalWallet{KeyHash: walletproof.KeyHash(b)}, nil
	}
	return proofsign.ExternalWallet{Address: b}, nil
}

func (f *walletFlags) answer() (sign1, key []byte, err error) {
	if sign1, err = decodeHexArg("--sign1", f.sign1, walletproof.MaxSign1Bytes); err != nil {
		return nil, nil, err
	}
	if key, err = decodeHexArg("--cose-key", f.coseKey, walletproof.MaxKeyBytes); err != nil {
		return nil, nil, err
	}
	return sign1, key, nil
}

// vaultKey resolves --key NAME --role R to the closed wallet key: the
// verification key of that name and role in the store, made into a key
// reference and through proofkey.FromRef, which refuses every role but
// payment and stake (SPO-Xwalletproof-SEC-074).
func (r *partyRun) vaultKey(ctx context.Context, name, role string) (proofkey.WalletKey, error) {
	// `apay.staking` names the stake key, whatever --role was left at
	if stem, ok := strings.CutSuffix(name, ".staking"); ok && stem != "" {
		name, role = stem, "stake"
	}
	kind, crole := ports.AddrVKey, custody.RolePayment
	if role == "stake" {
		kind, crole = ports.StakingVKey, custody.RoleStake
	}
	var raw []byte
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		var err error
		raw, err = rd.Get(ports.NamedRef{Name: name, Kind: kind})
		return err
	})
	if errors.Is(err, ports.ErrNotFound) {
		return proofkey.WalletKey{}, fmt.Errorf("no %s key named %q in this workspace", role, name)
	}
	if err != nil {
		return proofkey.WalletKey{}, err
	}
	env, err := keyfile.ParseEnvelope(raw)
	if err != nil {
		return proofkey.WalletKey{}, err
	}
	k32, err := env.Key32()
	if err != nil {
		return proofkey.WalletKey{}, err
	}
	h := txbuild.HashKey(k32)
	id, err := identity.NewRef(identity.KindKeyHash, h[:])
	if err != nil {
		return proofkey.WalletKey{}, err
	}
	return proofkey.FromRef(custody.KeyRef{Role: crole, Identity: id})
}

// confirmExternalKey checks an external wallet's key before anything is printed
// for it (no pool id this workspace knows, a history here of payment and stake
// only) and, for a key this workspace has no record of, asks the operator to
// type its role. Nothing here can show that such a key is not a pool cold key,
// so the operator states it. There is no flag for the answer, --yes does not
// give it, and with no terminal nothing is printed: the same rule as the typed
// fingerprint groups, because a wrong answer lets a cold key sign a binding (SPO-Xwalletproof-SEC-075).
func (a *app) confirmExternalKey(ctx context.Context, svc ownproof.Service, ext proofsign.ExternalWallet) error {
	known, err := svc.CheckExternal(ctx, ext)
	if err != nil {
		return bindErr(err)
	}
	if known {
		return nil
	}
	k := ext.KeyHash
	if len(ext.Address) != 0 {
		k, _, _ = walletproof.KeyOfAddress(ext.Address)
	}
	fmt.Fprintf(a.d.Out, "This workspace has no record of the wallet key %x.\n"+
		"It MUST be a payment or a stake key. It must NEVER be a pool cold key (a pool id) or any other cold key:\n"+
		"a proof signed by a cold key touches the cold device for something that is not a certificate.\n", k[:])
	typed, err := a.term.ReadLine(ctx, "Type the role of this key, payment or stake, to go on: ")
	if errors.Is(err, ErrNoTerminal) {
		return errors.New("no terminal: the role of a key this workspace does not know is typed by the operator, and there is no flag for it. Nothing was printed")
	}
	if err != nil {
		return err
	}
	if t := strings.TrimSpace(typed); t != "payment" && t != "stake" {
		return errors.New("the key's role was not confirmed as payment or stake: nothing was printed")
	}
	return nil
}

// printPrepared shows what an external wallet must sign, with the device, the
// dates and the key spelled out for the operator to compare with the wallet's
// screen.
func printPrepared(w io.Writer, p proofsign.Prepared, device party.Fingerprint) {
	fmt.Fprintf(w, "Sign this with the wallet whose key hash is %x.\n", p.WalletKey[:])
	fmt.Fprintf(w, "  payload (sign exactly this one line, not hashed):\n    %s\n  payload (hex)\n    %s\n  address to sign for (hex)\n    %s\n",
		p.PayloadText(), p.PayloadHex(), p.SignForHex())
	fmt.Fprintf(w, "  device       %s (the payload names it as %x; it ends in ...%x)\n", device, device[:], device[len(device)-4:])
	fmt.Fprintf(w, "  valid        %s to %s\n", time.Unix(p.Binding.From, 0).UTC().Format(time.DateTime+" MST"), time.Unix(p.Binding.Until, 0).UTC().Format(time.DateTime+" MST"))
	fmt.Fprintf(w, "If the wallet shows only hex, compare it with the payload hex above.\nThen, within %d minutes: the same command with --import --sign1 HEX --cose-key HEX\n", int(proofsign.PreparedLifetime/time.Minute))
}

func (a *app) partyBindCommand() *cobra.Command {
	var wf walletFlags
	cmd := &cobra.Command{
		Use:   "bind (--key NAME [--role payment|stake] | --print --wallet HEX | --import --sign1 HEX --cose-key HEX) [--lifetime-days N]",
		Short: "Prove your wallet in advance: a wallet key signs that this device is yours",
		Long: `The standing wallet proof: sign "wallet key K vouches for this device from T1
until T2" (the binding) and store it. A peer that enrolls this device checks the
signature. To answer a peer that asks now, over a fresh random number, use
spo party prove. With --key it is signed by a payment or stake key of this
workspace, in the vault or on a Ledger or Keystone (its role history must hold
only payment and stake). With --print the exact one-line
payload is printed for an external wallet's CIP-30 signData (not hashed), with
the device and the dates spelled out to compare with the wallet's screen; the
request is kept ten minutes, and --import takes the wallet's COSE_Sign1 and
COSE_Key back and checks them strictly. A new binding replaces the old one;
renew before it ends (spo party export warns 14 days ahead). Give it to a party
that will enroll you with spo party export FILE --binding BFILE, and to those
that did already with spo party proof send. Withdraw it with: spo party proof
revoke.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mode, err := wf.mode()
			if err != nil {
				return err
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				svc, err := r.self(ctx)
				if err != nil {
					return err
				}
				w := a.d.Out
				var res proofsign.BindingResult
				switch mode {
				case "key":
					if _, err := r.signing(); err != nil {
						return err
					}
					k, err := r.vaultKey(ctx, wf.key, wf.role)
					if err != nil {
						return err
					}
					if res, err = svc.Bind(ctx, k, wf.lifetime()); err != nil {
						return proveErr(err)
					}
				case "print":
					ext, err := wf.externalWallet()
					if err != nil {
						return err
					}
					if err := a.confirmExternalKey(ctx, svc, ext); err != nil {
						return err
					}
					p, err := svc.PrintBinding(ctx, ext, wf.lifetime())
					if err != nil {
						return bindErr(err)
					}
					printPrepared(w, p, svc.Device)
					return nil
				case "import":
					s1, key, err := wf.answer()
					if err != nil {
						return err
					}
					got, err := svc.ImportBinding(ctx, s1, key)
					if err != nil {
						return bindErr(err)
					}
					res = got.BindingResult
					if !got.KnownToStore {
						fmt.Fprintln(w, "note: this workspace has no record of the wallet key; it lives in the external wallet.")
					}
				}
				fmt.Fprintf(w, "Bound this device to the wallet key %x.\n  valid  %s to %s\nGive it to the parties that enroll you: spo party export FILE --binding BFILE\nTo the parties that enrolled you already: spo party proof send\n",
					res.WalletKey[:], time.Unix(res.Binding.From, 0).UTC().Format(time.DateTime+" MST"), time.Unix(res.Binding.Until, 0).UTC().Format(time.DateTime+" MST"))
				return nil
			})
		},
	}
	wf.add(cmd)
	return cmd
}

// bindErr says what to do about the refusals of a binding.
func bindErr(err error) error {
	var we *proofsign.WaitError
	switch {
	case errors.As(err, &we):
		return fmt.Errorf("%w. Run the command again in %s; nothing was signed", err, we.Wait)
	case errors.Is(err, ownproof.ErrNoPrepared):
		return err
	case errors.Is(err, proofsign.ErrPreparedExpired):
		return fmt.Errorf("%w: run it with --print again and sign the new request", err)
	case errors.Is(err, proofkey.ErrColdHistory), errors.Is(err, proofkey.ErrOtherRoleHistory), errors.Is(err, proofkey.ErrNoHistory),
		errors.Is(err, ownproof.ErrPoolID):
		return fmt.Errorf("%w: use a payment or stake key that was never anything else", err)
	}
	return err
}

// any reports whether a flag that chooses or describes a wallet key was given.
func (f *walletFlags) any() bool {
	return f.key != "" || f.print || f.imp || f.wallet != "" || f.sign1 != "" || f.coseKey != ""
}

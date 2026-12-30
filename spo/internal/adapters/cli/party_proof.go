package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/handles"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/ownproof"
	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
)

// The fresh wallet proof between two parties: `party challenge` asks, `party
// prove` answers, `party cosign` signs for a shared wallet on a member's own
// machine, and `party show` and `party list` say what is known of a peer. A proof
// is a label for the operator: nothing here gives a peer a right.

// proofKit is what the wallet proofs need beside the party ports.
func (r *partyRun) proofKit() multisig.ProofKit {
	check := r.proofCheck()
	binding := func(ctx context.Context, statement, key []byte, fp party.Fingerprint, existing []party.Party, now time.Time) (party.WalletProof, error) {
		p, _, err := check.CheckOffer(ctx, &parties.BindingEvidence{Statement: statement, Key: key}, fp, existing, now)
		return p, err
	}
	magic, _ := networkMagic(r.o) // 0 makes a challenge refused
	return multisig.ProofKit{Magic: magic, CheckKey: check.CheckKey, Binding: binding,
		Nonce: func() (n [walletproof.NonceSize]byte, err error) { _, err = rand.Read(n[:]); return n, err }}
}

func (a *app) partyChallengeCommand() *cobra.Command {
	var hours int
	cmd := &cobra.Command{
		Use:   "challenge NAME [--hours N]",
		Short: "Ask a party to prove its wallet now, over a fresh random number",
		Long: `Ask an enrolled party to sign a new random number with a key of its wallet. The
signed text names the number, your device, its device and the end of the time
allowed, so an old answer or one copied from someone else is refused. The
question waits in the outbox like every envelope (spo session, or by file spo
outbox export). The other operator answers with: spo party prove. See the
answer with: spo party show NAME.

A party has one open question: asking again replaces it. An answer never lets a
party do more than its enrollment does.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if hours < 1 || hours > 24 {
				return errors.New("--hours is 1 to 24")
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				if _, err := r.byName(ctx, args[0]); err != nil {
					return err
				}
				c, err := r.node().AskProof(ctx, args[0], time.Duration(hours)*time.Hour)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Asked %s to prove its wallet, until %s.\nThe question waits in the outbox: it goes when both are in a session (spo session), or by file with spo outbox export DIR. They answer with: spo party prove\n",
					args[0], utcText(c.Until))
				return nil
			})
		},
	}
	cmd.Flags().IntVar(&hours, "hours", 1, "how long the party has to answer, 1 to 24")
	return cmd
}

// proveFlags are the flags of `party prove`.
type proveFlags struct {
	keys            []string
	role            string
	script, address string
	print, imp      bool
	wallet, kind    string
	sign1, coseKey  []string
	yes             bool
}

func (f *proveFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringArrayVar(&f.keys, "key", nil, "a payment or stake key of this workspace, in the vault or on the hardware wallet (repeatable with --script)")
	cmd.Flags().StringVar(&f.role, "role", "payment", "the role of each --key: payment or stake")
	cmd.Flags().StringVar(&f.script, "script", "", "the wallet is this script: a native script (JSON) or a Plutus script file")
	cmd.Flags().StringVar(&f.address, "address", "", "also show the peer this address of the wallet (bech32); it is needed for an ADA Handle to be found")
	cmd.Flags().BoolVar(&f.print, "print", false, "print the text to sign, for the wallet's own software (CIP-30 signData) or a co-signer")
	cmd.Flags().StringVar(&f.wallet, "wallet", "", "with --print: the external wallet's key hash (56 hex) or address (hex)")
	cmd.Flags().BoolVar(&f.imp, "import", false, "answer with signatures made elsewhere")
	cmd.Flags().StringArrayVar(&f.sign1, "sign1", nil, "with --import: a COSE_Sign1, hex (repeatable with --script)")
	cmd.Flags().StringArrayVar(&f.coseKey, "cose-key", nil, "with --import: the COSE_Key of the --sign1 in the same place, hex")
	cmd.Flags().StringVar(&f.kind, "wallet-kind", "", "with --import: say that the key is in software or on hardware; the peer sees it as your word")
	cmd.Flags().BoolVar(&f.yes, "yes", false, "send an answer that does not prove the wallet without asking")
}

func (f *proveFlags) check() error {
	switch {
	case f.role != "payment" && f.role != "stake":
		return fmt.Errorf("--role %q: a wallet key is a payment or a stake key, never a cold key", f.role)
	case f.print && (f.imp || len(f.keys) > 0):
		return errors.New("--print only prints the text: give --key or --import in the command that answers")
	case f.print && (f.wallet == "") == (f.script == ""):
		return errors.New("--print needs --wallet HEX (a key wallet) or --script FILE (a shared wallet)")
	case !f.print && f.wallet != "":
		return errors.New("--wallet goes with --print")
	case f.imp != (len(f.sign1) > 0) || len(f.sign1) != len(f.coseKey):
		return errors.New("--import needs --sign1 HEX and --cose-key HEX, in pairs")
	case f.kind != "" && (!f.imp || f.script != ""):
		return errors.New("--wallet-kind goes with --import of a key wallet's signature")
	case f.kind != "" && f.kind != "software" && f.kind != "hardware":
		return errors.New("--wallet-kind is software or hardware")
	case !f.print && f.script == "" && len(f.keys)+len(f.sign1) != 1:
		return errors.New("give one of --key NAME, --print --wallet HEX, --import --sign1 HEX --cose-key HEX, or --script FILE for a script wallet")
	case len(f.keys)+len(f.sign1) > party.MaxProofSignatures:
		return fmt.Errorf("at most %d signatures go in one answer", party.MaxProofSignatures)
	}
	return nil
}

func (a *app) partyProveCommand() *cobra.Command {
	var f proveFlags
	cmd := &cobra.Command{
		Use:   "prove [NAME] [--key K [--role payment|stake]]... [--script FILE] [--address ADDR] [--print --wallet HEX | --import --sign1 HEX --cose-key HEX]",
		Short: "Answer a party that asked for a wallet proof",
		Long: `Without NAME: list the parties that ask this device to prove its wallet. With
NAME: sign their random number with a key of your wallet and send the answer.
Nothing is ever signed by itself.

--key signs with a payment or stake key of this workspace, in the vault or on a
Ledger or Keystone. For a Trezor or any other wallet, --print --wallet HEX
prints the text for its own software (CIP-30 signData, not hashed), and --import
takes the answer. A pool cold key never signs a wallet proof.

--script FILE proves a shared wallet. For a native script (multi-signature, with
or without time locks) give as many --key and --import signatures as the script
needs; other members sign with spo party cosign on their own machines. With too
few the peer sees "partly proven". For a Plutus script the peer sees a smart
contract, which no signature can prove.

--address shows the peer an address of this wallet. Only the part your key or
script stands for is proven, not a staking part beside it.

You see what the peer will see before it is sent; one question takes one answer.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				if err := f.check(); err != nil {
					return err
				}
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				if len(args) == 0 {
					return a.listProofRequests(ctx, r)
				}
				return a.prove(ctx, r, args[0], &f)
			})
		},
	}
	f.add(cmd)
	return cmd
}

func (a *app) listProofRequests(ctx context.Context, r *partyRun) error {
	reqs, err := r.node().ProofRequests(ctx)
	if err != nil {
		return err
	}
	if len(reqs) == 0 {
		fmt.Fprintln(a.d.Out, "No party waits for a wallet proof.")
	}
	key := "--key NAME"
	if len(reqs) > 0 {
		if args := r.proveArgs(ctx); len(args) > 0 {
			key = strings.ReplaceAll(strings.Join(args, " "), "=", " ")
		}
	}
	for _, q := range reqs {
		fmt.Fprintf(a.d.Out, "%s asks for a wallet proof until %s\n  answer with: spo party prove %s %s\n", q.Name, utcText(q.Challenge.Until), q.Name, key)
	}
	return nil
}

// scriptOf reads --script.
func scriptOf(path string) (language uint8, script []byte, hash walletproof.KeyHash, err error) {
	fh, err := os.Open(path)
	if err != nil {
		return 0, nil, hash, err
	}
	defer fh.Close()
	const most = 8 * party.MaxProofScriptBytes
	raw, err := io.ReadAll(io.LimitReader(fh, most+1))
	if err != nil {
		return 0, nil, hash, err
	}
	if len(raw) > most {
		return 0, nil, hash, fmt.Errorf("%s: too large for a script file", path)
	}
	if language, script, err = nativescript.FromFile(raw); err != nil {
		return 0, nil, hash, fmt.Errorf("%s: %w", path, err)
	}
	if len(script) > party.MaxProofScriptBytes {
		return 0, nil, hash, fmt.Errorf("%s: the script has %d bytes, an answer takes %d", path, len(script), party.MaxProofScriptBytes)
	}
	return language, script, nativescript.Hash(language, script), nil
}

func (a *app) prove(ctx context.Context, r *partyRun, name string, f *proveFlags) error {
	w := a.d.Out
	n := r.node()
	q, err := n.ProofRequestOf(ctx, name)
	if err != nil {
		return err
	}
	ans := party.ProofAnswer{Nonce: q.Challenge.Nonce}
	if f.script != "" {
		ans.IsScript = true
		var h walletproof.KeyHash
		if ans.Language, ans.Script, h, err = scriptOf(f.script); err != nil {
			return err
		}
		ans.Wallet = h
	}
	if f.address != "" {
		if _, ans.Address, err = chain.Bech32Decode(f.address); err != nil {
			return fmt.Errorf("--address: %w", err)
		}
	}
	if f.print {
		return a.printChallenge(ctx, r, q, ans, f)
	}
	stmt := func() walletproof.ChallengeStatement {
		return walletproof.ChallengeStatement{Challenge: q.Challenge, Wallet: walletproof.Credential{Script: ans.IsScript, Hash: ans.Wallet}}
	}
	for _, name := range f.keys {
		svc, err := r.signing()
		if err != nil {
			return err
		}
		k, err := r.vaultKey(ctx, name, f.role)
		if err != nil {
			return err
		}
		if err := r.refusePoolID(ctx, k); err != nil {
			return err
		}
		if !ans.IsScript {
			ans.Wallet = k.KeyHash()
			if ans.Claim, err = r.keyClaim(ctx, k); err != nil {
				return err
			}
		}
		sm, err := svc.SignChallenge(ctx, k, stmt())
		if err != nil {
			return proveErr(err)
		}
		ans.Signatures = append(ans.Signatures, party.ProofSignature{Statement: sm.Sign1, Key: sm.Key})
	}
	for i := range f.sign1 {
		s1, err := decodeHexArg("--sign1", f.sign1[i], party.MaxProofStatementBytes)
		if err != nil {
			return err
		}
		ck, err := decodeHexArg("--cose-key", f.coseKey[i], party.MaxProofKeyBytes)
		if err != nil {
			return err
		}
		if !ans.IsScript {
			vk, err := walletproof.ParseCOSEKey(ck)
			if err != nil {
				return fmt.Errorf("--cose-key: %w", err)
			}
			ans.Wallet = walletproof.KeyHash(cose.Blake2b224(vk[:]))
			ans.Claim = map[string]party.KeyClaim{"software": party.ClaimSoftware, "hardware": party.ClaimHardware}[f.kind]
		}
		ans.Signatures = append(ans.Signatures, party.ProofSignature{Statement: s1, Key: ck})
	}
	seen, err := n.InspectProof(ctx, q, ans)
	if err != nil {
		return fmt.Errorf("the answer would be refused, nothing was sent: %w", err)
	}
	fmt.Fprintf(w, "%s will see:\n", q.Name)
	printAssessment(w, seen)
	if seen.Standing != peerproof.StandingProven {
		ok, err := a.confirm(ctx, "This does not prove the wallet, and a question takes one answer. Send it all the same?", f.yes)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not sent: the question still waits for an answer")
		}
	}
	if _, err := n.AnswerProof(ctx, q, ans); err != nil {
		return err
	}
	fmt.Fprintf(w, "The answer to %s waits in the outbox: spo outbox export DIR (by file), or a session (spo session).\n", q.Name)
	return nil
}

// keyClaim is what this side says of where its key is.
func (r *partyRun) keyClaim(ctx context.Context, k proofkey.WalletKey) (party.KeyClaim, error) {
	f := r.kit().KeyOnDevice
	if f == nil {
		return party.ClaimNone, nil
	}
	hw, err := f(ctx, k)
	switch {
	case err != nil:
		return party.ClaimNone, err
	case hw:
		return party.ClaimHardware, nil
	}
	return party.ClaimSoftware, nil
}

// refusePoolID refuses a key whose hash is a pool id this workspace knows, before
// it signs anything: the role history alone does not show a cold key that was
// imported under another name when its pool is kept here only by its id.
//
// spec: SPO-Xwalletproof-SEC-075
func (r *partyRun) refusePoolID(ctx context.Context, k proofkey.WalletKey) error {
	ids, err := r.knownPoolIDs(ctx)
	if err != nil {
		return err
	}
	if ids[[28]byte(k.KeyHash())] {
		return bindErr(fmt.Errorf("%w: nothing was signed", ownproof.ErrPoolID))
	}
	return nil
}

// whoIs says who the device of a fingerprint is to this workspace.
func (r *partyRun) whoIs(ctx context.Context, fp party.Fingerprint) (string, error) {
	l, err := r.kit().Kit.Local(ctx)
	if err != nil {
		return "", partyIdentityErr(err)
	}
	own := l.Identity().Fingerprint()
	l.Destroy()
	if fp == own {
		return "this device", nil
	}
	who := "not a party you enrolled"
	err = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		ps, err := r.kit().Registry.List(rd)
		for _, p := range ps {
			if p.Fingerprint == fp {
				who = fmt.Sprintf("your party %s (%s)", p.Name, p.State)
			}
		}
		return err
	})
	return who, err
}

func proveErr(err error) error {
	if errors.Is(err, proofport.ErrProofUnsupported) {
		return fmt.Errorf("%w. Then answer with --import", err)
	}
	return bindErr(err)
}

// printChallenge prints the text a wallet outside this workspace signs.
func (a *app) printChallenge(ctx context.Context, r *partyRun, q multisig.ProofRequest, ans party.ProofAnswer, f *proveFlags) error {
	w := a.d.Out
	s := walletproof.ChallengeStatement{Challenge: q.Challenge, Wallet: walletproof.Credential{Script: ans.IsScript, Hash: ans.Wallet}}
	how := "answer with --import --sign1 HEX --cose-key HEX"
	if ans.IsScript {
		if ans.Language != 0 {
			return errors.New("nobody holds a key for a smart contract, so there is nothing to sign: answer with --script FILE alone")
		}
		how = "give the same --script FILE again with --import and one --sign1 and --cose-key for each member"
	} else {
		ext, err := (&walletFlags{wallet: f.wallet}).externalWallet()
		if err != nil {
			return err
		}
		svc, err := r.self(ctx)
		if err != nil {
			return err
		}
		if err := a.confirmExternalKey(ctx, svc, ext); err != nil {
			return err
		}
		s.Wallet.Hash = ext.KeyHash
		if len(ext.Address) != 0 {
			if s.Wallet.Hash, _, err = walletproof.KeyOfAddress(ext.Address); err != nil {
				return err
			}
		}
	}
	p, err := s.Render()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "Sign this for the %s.\n  payload (exactly this one line, not hashed):\n    %s\n  payload (hex)\n    %x\n", credentialText(s.Wallet), p, p)
	printStatementParts(w, s)
	if ans.IsScript {
		fmt.Fprintln(w, "Each member signs with a payment or stake key that the script names, never with a pool cold key: spo party cosign PAYLOAD --script FILE --key NAME, or a wallet's CIP-30 signData.")
	}
	fmt.Fprintf(w, "Then, before that time, %s.\n", how)
	return nil
}

func printStatementParts(w io.Writer, s walletproof.ChallengeStatement) {
	fmt.Fprintf(w, "  network      magic %d\n  for device   %s\n  asked by     %s\n  valid        %s to %s\n", s.Challenge.Network, s.Challenge.Device, s.Challenge.Verifier, utcText(s.Challenge.From), utcText(s.Challenge.Until))
}

func credentialText(c walletproof.Credential) string {
	if c.Script {
		return fmt.Sprintf("script wallet %x", c.Hash[:])
	}
	return fmt.Sprintf("wallet key %x", c.Hash[:])
}

func utcText(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.DateTime + " MST") }

func (a *app) partyCosignCommand() *cobra.Command {
	var key, role, script string
	cmd := &cobra.Command{
		Use:   "cosign PAYLOAD --script FILE --key NAME [--role payment|stake]",
		Short: "Sign another member's proof of a shared wallet",
		Long: `Sign the text that "spo party prove NAME --script FILE --print" printed on the
machine of another member of a multi-signature wallet. PAYLOAD is that text, or
its hex. FILE is your own copy of the script: the text must name its hash, and
the script must name your key. You are shown the device the proof is for and
asked before anything is signed. Give the two hex values that are printed to the
member who asked.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if key == "" || script == "" {
				return errors.New("--key NAME and --script FILE are required")
			}
			if role != "payment" && role != "stake" {
				return fmt.Errorf("--role %q: a wallet key is a payment or a stake key, never a cold key", role)
			}
			text := []byte(strings.TrimSpace(args[0]))
			if !bytes.HasPrefix(text, []byte(walletproof.ChallengeLabel)) {
				b, err := decodeHexArg("PAYLOAD", args[0], party.MaxProofStatementBytes)
				if err != nil {
					return err
				}
				text = b
			}
			s, err := walletproof.ParseChallengeText(text)
			if err != nil {
				return err
			}
			lang, raw, h, err := scriptOf(script)
			if err != nil {
				return err
			}
			if lang != 0 || !s.Wallet.Script || s.Wallet.Hash != h {
				return errors.New("the text is not a proof of the native script in FILE: nothing was signed")
			}
			ns, err := nativescript.Parse(raw)
			if err != nil {
				return err
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				magic, err := networkMagic(r.o)
				if err != nil {
					return err
				}
				if s.Challenge.Network != magic {
					return fmt.Errorf("the text is for the network with magic %d, and this workspace is on the one with magic %d: nothing was signed", s.Challenge.Network, magic)
				}
				svc, err := r.signing()
				if err != nil {
					return err
				}
				k, err := r.vaultKey(ctx, key, role)
				if err != nil {
					return err
				}
				if err := r.refusePoolID(ctx, k); err != nil {
					return err
				}
				member := false
				for _, m := range ns.Keys() {
					member = member || walletproof.KeyHash(m) == k.KeyHash()
				}
				if !member {
					return fmt.Errorf("the script does not name the %s key %s: nothing was signed", role, key)
				}
				w := a.d.Out
				fmt.Fprintf(w, "This says that the %s belongs to a device that is not necessarily yours.\n", credentialText(s.Wallet))
				printStatementParts(w, s)
				device, err := r.whoIs(ctx, s.Challenge.Device)
				if err != nil {
					return err
				}
				verifier, err := r.whoIs(ctx, s.Challenge.Verifier)
				if err != nil {
					return err
				}
				fmt.Fprintf(w, "  The device is %s; the one that asked is %s.\n", device, verifier)
				ok, err := a.askYes(ctx, "Is that the device of the member who asked you, and do you sign?")
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("nothing was signed")
				}
				sm, err := svc.SignChallenge(ctx, k, s)
				if err != nil {
					return proveErr(err)
				}
				fmt.Fprintf(w, "--sign1 %x --cose-key %x\n", sm.Sign1, sm.Key)
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "a payment or stake key of this workspace that the script names")
	cmd.Flags().StringVar(&role, "role", "payment", "the role of --key: payment or stake")
	cmd.Flags().StringVar(&script, "script", "", "your own copy of the wallet's native script")
	return cmd
}

// ---- what is known of a peer -----------------------------------------------------------

// lookupTime bounds the handle lookups of one command.
const lookupTime = 30 * time.Second

// peerView is what a command shows of the peers' wallets.
type peerView struct {
	fresh   map[party.Fingerprint]multisig.PeerProof
	waiting map[party.Fingerprint]time.Time
	// skip is why no handle is looked up, "" when they are.
	skip    string
	labels  handles.Labeller
	now     time.Time
	revokes parties.WalletRevokes
	offers  map[string]multisig.ProofOffer // by local name
	asked   map[party.Fingerprint]multisig.Renewal
	// found is told what a lookup found, nil when nobody keeps it.
	found func(p party.Fingerprint, address, text string)
}

func (r *partyRun) peerView(ctx context.Context, lookup bool, skip string) (peerView, error) {
	v := peerView{skip: skip, now: r.env.Clock.Now()}
	if sh := r.a.d.Shared; sh != nil {
		v.found = sh.remember
	}
	if r.o.Mode == ModeOffline {
		v.skip = "offline mode"
	} else if lookup {
		v.skip = ""
		v.labels = handles.Labeller{Policy: r.env.HandlePolicy, Utxos: r.env.Utxos, Cross: r.env.UtxoCross}
	}
	var err error
	if v.fresh, v.waiting, err = r.node().PeerProofs(ctx); err != nil {
		return v, err
	}
	offers, err := r.node().ProofOffers(ctx)
	if err != nil {
		return v, err
	}
	v.offers = map[string]multisig.ProofOffer{}
	for _, o := range offers {
		v.offers[o.Name] = o
	}
	_, asked, err := r.node().Renewals(ctx)
	if err != nil {
		return v, err
	}
	v.asked = map[party.Fingerprint]multisig.Renewal{}
	for _, q := range asked {
		v.asked[q.Identity] = q
	}
	err = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		var err error
		v.revokes, err = parties.ReadRevokes(rd)
		return err
	})
	return v, err
}

// revoked is when, and by whom, the recorded binding of p was withdrawn, if it was.
func (v peerView) revoked(p party.Party) (parties.Withdrawal, bool) {
	if p.Proof == nil {
		return parties.Withdrawal{}, false
	}
	return v.revokes.Revoked(*p.Proof)
}

// withdrawer is who withdrew a wallet proof.
func withdrawer(byDevice bool) string {
	if byDevice {
		return "the device itself"
	}
	return "the wallet key"
}

// ending says that the recorded wallet proof of p stands and ends within
// ownproof.RenewMargin, and in how many days.
//
// spec: SPO-Xmail-OUT-014
func (v peerView) ending(p party.Party) (days int, soon bool) {
	b := p.Proof
	if b == nil || b.Unverified != "" {
		return 0, false
	}
	if _, gone := v.revoked(p); gone {
		return 0, false
	}
	left := time.Unix(b.Until, 0).Sub(v.now)
	return int(left / (24 * time.Hour)), left >= 0 && left <= ownproof.RenewMargin
}

// endsIn is "in N days" for the end of a wallet proof.
func endsIn(days int) string {
	switch days {
	case 0:
		return "within a day"
	case 1:
		return "in 1 day"
	}
	return fmt.Sprintf("in %d days", days)
}

// renewText is what to do about a proof that ends or has ended: nothing more when
// the party was asked already.
func (v peerView) renewText(p party.Party) string {
	if q, ok := v.asked[p.Fingerprint]; ok {
		return "you asked for a newer one at " + mail.Clock(q.At)
	}
	return "ask for a newer one with: spo party proof ask " + p.Name
}

// print writes what is known of a party's wallet: the binding given at
// enrollment, the latest fresh proof and the handle at a proven address.
//
// spec: SPO-Xparty-OUT-103
func (v peerView) print(ctx context.Context, w, errw io.Writer, p party.Party) {
	b := p.Proof
	if b != nil {
		fmt.Fprintf(w, "  wallet key %x  binding until %s\n", b.WalletKey[:], utcText(b.Until))
		gone, revoked := v.revoked(p)
		switch {
		case b.Unverified != "":
			warnUnverified(errw, p.Name, b.Unverified)
		case revoked:
			fmt.Fprintf(w, "    REVOKED: %s withdrew it, as of %s: it proves nothing now\n", withdrawer(gone.ByDevice), utcText(gone.At.Unix()))
		case v.now.Unix() > b.Until:
			fmt.Fprintf(w, "    the binding has ended: it proves nothing now. They renew it with: spo party bind, then spo party proof send\n")
			fmt.Fprintf(w, "    %s\n", v.renewText(p))
		default:
			fmt.Fprintf(w, "    %s\n    proven: the key signed for this device, valid from %s\n", peerproof.KeyTypeText(party.ClaimNone), utcText(b.From))
			if days, soon := v.ending(p); soon {
				fmt.Fprintf(w, "    ENDS %s; %s\n", strings.ToUpper(endsIn(days)), v.renewText(p))
			}
		}
	}
	f, has := v.fresh[p.Fingerprint]
	switch {
	case has && f.Damaged != "":
		fmt.Fprintf(w, "  fresh proof: the stored answer no longer verifies (%s): it proves nothing\n", safeText(f.Damaged))
	case has && !f.Revoked.IsZero():
		fmt.Fprintf(w, "  fresh proof, checked %s: REVOKED, %s withdrew it as of %s: it proves nothing now\n", f.At.UTC().Format(time.DateTime+" MST"), withdrawer(f.RevokedByDevice), utcText(f.Revoked.Unix()))
	case has:
		fmt.Fprintf(w, "  fresh proof, checked %s; it says nothing about later\n", f.At.UTC().Format(time.DateTime+" MST"))
		printAssessment(w, f.Assessment)
		if b != nil && b.Unverified == "" && !multisig.SameWallet(f.Assessment, b.WalletKey) {
			fmt.Fprintln(w, "    note: this is another wallet than the one of the binding above")
		}
	case b == nil:
		fmt.Fprintf(w, "  wallet: not proven; ask with: spo party challenge %s\n", p.Name)
	}
	if o, ok := v.offers[p.Name]; ok {
		fmt.Fprintf(w, "  a newer wallet proof is offered (wallet key %x, until %s); nothing changes until: spo party proof accept %s\n", o.WalletKey[:], utcText(o.Until.Unix()), p.Name)
	}
	if t, ok := v.waiting[p.Fingerprint]; ok {
		fmt.Fprintf(w, "  a question for a fresh proof is open until %s\n", t.UTC().Format(time.DateTime+" MST"))
	}
	if b != nil || has {
		fmt.Fprintf(w, "  ADA Handle: %s\n", v.handleText(ctx, p))
	}
}

// printAssessment writes a fresh proof as the operator reads it.
func printAssessment(w io.Writer, a peerproof.Assessment) {
	fmt.Fprintf(w, "    %s\n    %s\n    %s\n", a.TypeText(), a.StandingText(), credentialText(a.Wallet))
	if len(a.Address) == 0 {
		return
	}
	note := "named by the peer, not proven"
	if a.Standing == peerproof.StandingProven {
		note = "of the proven wallet"
		if a.StakeUnchecked {
			note += "; its staking part is not checked"
		}
	}
	fmt.Fprintf(w, "    address %s (%s)\n", addressText(a.Address), note)
}

// addressText is the bech32 form of a checked Shelley address.
func addressText(b []byte) string {
	hrp := "addr"
	if peerproof.IsReward(b) {
		hrp = "stake"
	}
	if b[0]&0x0f == 0 {
		hrp += "_test"
	}
	s, err := chain.Bech32Encode(hrp, b)
	if err != nil {
		return fmt.Sprintf("%x", b)
	}
	return s
}

// provenAddress is the payment address of the party's proven wallet: that of the
// fresh proof, else the one the binding was signed for. The text says why there
// is none.
func (v peerView) provenAddress(p party.Party) ([]byte, string) {
	const noAddress = "the peer gave no address, only a key"
	if f, ok := v.fresh[p.Fingerprint]; ok && f.Damaged == "" {
		switch {
		case !f.Revoked.IsZero():
			return nil, "it was withdrawn"
		case f.Standing != peerproof.StandingProven:
			return nil, "the wallet is not proven"
		case len(f.Address) == 0:
			return nil, noAddress
		case peerproof.IsReward(f.Address):
			return nil, "the peer gave a stake address, which holds no assets"
		}
		return f.Address, ""
	}
	if _, gone := v.revoked(p); gone {
		return nil, "it was withdrawn"
	}
	if p.Proof == nil || p.Proof.Unverified != "" || v.now.Unix() > p.Proof.Until {
		return nil, "the wallet is not proven"
	}
	st, err := walletproof.ParseStatement(p.Proof.Statement)
	if err != nil {
		return nil, "the wallet is not proven"
	}
	addr := st.Address()
	if len(addr) == walletproof.KeyHashSize || peerproof.IsReward(addr) {
		return nil, noAddress
	}
	if _, part, err := walletproof.KeyOfAddress(addr); err != nil || (part != walletproof.PartEnterprise && part != walletproof.PartBasePayment) {
		return nil, noAddress
	}
	return addr, ""
}

// handleText is the handle line. It is a chain lookup and says so; what was not
// read or not answered is never "none".
//
// spec: SPO-Xparty-OUT-102, SPO-Xparty-INV-105
func (v peerView) handleText(ctx context.Context, p party.Party) string {
	addr, why := v.provenAddress(p)
	if why == "" {
		why = v.skip
	}
	if why != "" {
		return "not looked up (" + why + ")"
	}
	text := v.lookupHandle(ctx, addr)
	if v.found != nil {
		v.found(p.Fingerprint, addressText(addr), text)
	}
	return text
}

func (v peerView) lookupHandle(ctx context.Context, addr []byte) string {
	got := v.labels.At(ctx, chain.Address(addressText(addr)))
	var by []string
	for _, s := range got.Sources {
		by = append(by, string(s))
	}
	from := " (chain lookup by " + strings.Join(by, " and ") + ", not a proof)"
	if names, ok := got.Reading.Get(); ok {
		const show = 5
		more := ""
		if len(names) > show {
			more = fmt.Sprintf(" and %d more", len(names)-show)
			names = names[:show]
		}
		return strings.Join(names, ", ") + more + from
	}
	if got.Reading.IsNone() {
		return "none at this address" + from
	}
	return "unknown: " + safeText(got.Reading.Why())
}

// printPeer writes one party with everything known of it.
func (v peerView) printPeer(ctx context.Context, w, errw io.Writer, p party.Party) {
	fmt.Fprintf(w, "%s  %s  roles %v\n  label %s  fingerprint %s\n", p.Name, p.State, p.Roles, safeText(p.Identity.Label), p.Fingerprint)
	if t := untilText(p); t != "" {
		fmt.Fprintf(w, "  %s\n", t)
	}
	if p.HasRole(party.RoleCoordinator) {
		fmt.Fprintf(w, "  scope: %s\n", scopeText(p.Scope))
	}
	if p.Identity.Node != nil {
		fmt.Fprintf(w, "  tailcat node key %x\n", p.Identity.Node[:])
	}
	v.print(ctx, w, errw, p)
}

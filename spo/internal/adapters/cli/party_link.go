package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/app/stake"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// LinkOps builds the peer link (ADR 0016 decision 4). The composition root
// supplies it; nil functions mean a build without it.
type LinkOps struct {
	// OutboxPoll is how often a session reads the outbox for what another command
	// queued; zero is the session's own default (session.Session.Poll).
	OutboxPoll time.Duration
	// Registry is the party registry with the change a link card makes.
	Registry peerlink.Linker
	// NewAddress chooses this device's address (the nearest relay region of the
	// map) for node, nil for its sealed node key, and psk, the tunnel's pre-shared
	// key. It starts no tunnel and stores nothing.
	NewAddress func(ctx context.Context, derpMapURL string, node, psk *secret.Buffer) (*secret.Buffer, error)
	// DialKey is the public key this device dials the peer with that listen key
	// under.
	DialKey func(peer party.NodeKey) (party.NodeKey, error)
	// CheckAddress refuses an address that does not lead to the node key, or that
	// names a relay this device should not contact. derpMapURL is the operator's
	// own setting: only a map served from this computer admits a loopback relay.
	CheckAddress func(derpMapURL string, address []byte, node party.NodeKey) error
	// PeerDialKey is the public key the peer with that listen key dials this
	// device under.
	PeerDialKey func(peer party.NodeKey) (party.NodeKey, error)
	// CheckRelay asks the group's own relay, at that address, whether it admits this
	// device's key (peer nil) or the one that peer dials it under. relay.ErrNotAdmitted:
	// it does not.
	CheckRelay func(ctx context.Context, address string, peer *party.NodeKey) error
	// PeerDialKeyWith is PeerDialKey for a node key of this device that is not
	// stored yet.
	PeerDialKeyWith func(node *secret.Buffer, peer party.NodeKey) (party.NodeKey, error)
	// Hold keeps every tunnel of this workspace from starting until release is
	// called, and refuses while one runs, in this process or another.
	Hold func() (release func(), err error)
	// Start brings the link up. It refuses while another tunnel of this workspace
	// runs, in this process or another.
	Start func(ctx context.Context, c LinkConfig) (peerport.Link, error)
}

// LinkConfig is what a running link needs from the command.
type LinkConfig struct {
	Directory  peerport.Directory
	DERPMapURL string
	// OnFault is told what goes wrong while the link runs; see
	// adapters/peerlink.Config. It must not block.
	OnFault func(error)
	// Activity: see adapters/peerlink.Config.
	Activity bool
}

func (r *partyRun) linkService() (peerlink.Service, error) {
	k := r.kit()
	if k.Link.Registry == nil || k.Link.Start == nil {
		return peerlink.Service{}, errors.New("this build has no peer link")
	}
	_, derp := r.tailcatSettings()
	check := func(address []byte, node party.NodeKey) error { return k.Link.CheckAddress(derp, address, node) }
	return peerlink.Service{Store: r.s.Store, Parties: k.Link.Registry, Replay: k.Replay, Kit: k.Kit, Clock: r.env.Clock,
		Guard: secret.TryTake, CheckAddress: check, PeerDial: k.Link.PeerDialKey}, nil
}

// ownLinkAddress opens this device's link address, choosing and storing one when
// there is none or when renew asks for another. A renewed one has a new pre-shared
// key as well, stored in the same transaction, so that no address handed out before
// opens a tunnel of this device any more. The caller destroys it.
//
// spec: SPO-Xpeerlink-IF-203
func (r *partyRun) ownLinkAddress(ctx context.Context, renew bool) (addr *secret.Buffer, isNew bool, err error) {
	if _, err := r.nodeKey(ctx, false); err != nil {
		return nil, false, err
	}
	if !renew {
		if addr, err = r.openSecret(ctx, peerport.OwnAddress); !errors.Is(err, ports.ErrNotFound) {
			return addr, false, err
		}
	}
	var psk *secret.Buffer
	if renew {
		psk, err = r.kit().Tailcat.NewNodeKey() // 32 random bytes: a pre-shared key is one too
	} else if err = r.ensureLinkKeys(ctx, peerlink.LinkKeysRequest{PSK: true}); err == nil {
		psk, err = r.openSecret(ctx, peerport.OwnPSK) // one that is there is kept: an invitation may name it
	}
	if err != nil {
		return nil, false, err
	}
	defer psk.Destroy()
	_, derp := r.tailcatSettings()
	nctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if addr, err = r.kit().Link.NewAddress(nctx, derp, nil, psk); err != nil {
		return nil, false, fmt.Errorf("choosing this device's relay region: %w", err)
	}
	stored, err := peerlink.StoreLinkAddress{Store: r.s.Store}.Run(ctx, addr, psk, renew)
	if err != nil || !stored {
		addr.Destroy()
	}
	if err != nil {
		return nil, false, err
	}
	if !stored { // another computer of the workspace chose one meanwhile: that one stays
		addr, err = r.openSecret(ctx, peerport.OwnAddress)
		return addr, false, err
	}
	return addr, true, nil
}

// hasLinkAddress says whether this device ever had an address to give out.
func (r *partyRun) hasLinkAddress(ctx context.Context) (had bool, err error) {
	err = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		had, err = rd.Exists(peerport.OwnAddress)
		return err
	})
	return had, err
}

// startLink brings the peer link up for a command: the one place where the Mail
// commands (issue #35) get a peerport.Link. The caller closes it, and an error of
// Close is the command's error: a tunnel that did not stop must reach the exit
// status (concern T9).
func (r *partyRun) startLink(ctx context.Context, activity bool, onFault func(error)) (peerport.Link, error) {
	if m := (needNetwork{}).missing(r.env); m != "" {
		return nil, errors.New(m)
	}
	svc, err := r.linkService()
	if err != nil {
		return nil, err
	}
	addr, _, err := r.ownLinkAddress(ctx, false)
	if err != nil {
		return nil, err
	}
	addr.Destroy()
	_, derp := r.tailcatSettings()
	return r.kit().Link.Start(ctx, LinkConfig{Directory: svc, DERPMapURL: derp, OnFault: onFault, Activity: activity})
}

func (a *app) partyCardCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "card",
		Short: "Link cards: meet a peer with one file each, and let your two devices reach each other",
		Long: `A link card is what you give another operator to meet: your public identity, how
to reach your device, the wallet proof of spo party bind if you have one, and the
public stake keys you choose to share. All of it is signed by your identity. It
holds no secret key.

Meeting a peer, one file each way:

  A: spo party card export alice.card
  B: spo party card export bob.card
     each sends the file to the other, any way; then they TALK: each reads the
     first four groups of the fingerprint that the export printed
  A: spo party enroll bob.card --as bob --role ...     (types B's groups)
  B: spo party enroll alice.card --as alice --role ... (types A's groups)

Then spo session on both. Enrolment takes the card in the same step.

As a picture, to hand out or to show to a camera:

  spo party card export me.svg --title "Quartz pool"
  spo party card scan their.card                       (then spo party enroll)

For a session with somebody you will not work with again: enroll them for a time, and
give them an access card, spo party card access.

A card made like this is not encrypted: whoever carries it reads where your
device can be called (its relay region and the key of the tunnel) and, if
included, your wallet proof. They still cannot connect: only the parties you
enrolled are admitted. With --for NAME, for a party that is enrolled already, the
address is sealed so that only NAME can read it. spo party card import takes a
card of a party that is enrolled already.

Parties with an invitation of an earlier version keep working with spo party
connect.

Both identities need a tailcat node key to connect: spo party init makes one,
except in offline mode or with --tailcat=false; spo party rotate --tailcat adds
one later.`,
	}
	c.AddCommand(a.partyCardExportCommand(), a.partyCardImportCommand(), a.partyCardListCommand(), a.partyCardScanCommand(), a.partyCardAccessCommand())
	return c
}

// standingProof is this device's wallet binding as a binding file, nil with the
// reason when there is none a peer would take.
func (r *partyRun) standingProof(ctx context.Context) (file []byte, why string, err error) {
	svc, err := r.self(ctx)
	if err != nil {
		return nil, "", err
	}
	s, err := svc.Status(ctx)
	if err != nil {
		return nil, "", err
	}
	switch {
	case s.Binding == nil:
		return nil, "none is bound (spo party bind)", nil
	case s.Expired:
		return nil, "it has ended: renew it with spo party bind", nil
	}
	st, err := svc.Load(ctx)
	if err != nil {
		return nil, "", err
	}
	b, err := st.BindingFile()
	if err != nil {
		return nil, "none is bound (spo party bind)", nil
	}
	return b, "", nil
}

func (a *app) partyCardExportCommand() *cobra.Command {
	var name, title, life string
	var stakeKeys []string
	var renew, overwrite, noProof bool
	cmd := &cobra.Command{
		Use:   "export FILE [--for NAME] [--stake-key NAME]... [--no-proof] [--title TEXT] [--valid-for TIME] [--new-address] [--overwrite]",
		Short: "Write this device's link card, to meet a peer",
		Long: `Write this device's link card to FILE: the public identity, the link address,
the standing wallet proof (spo party bind), and the public key of each
--stake-key. The other operator takes it in within 7 days with spo party enroll
FILE, typing the first four groups of your fingerprint that you read to them.

A FILE whose name ends in .svg is drawn as a picture with a QR code, to hand out like
a business card: your name, --title under it, and the link. It is of you and not of a
wallet: no address is on it, so it stays good when your wallets change. It is taken for
a year (--valid-for says otherwise), and holds no wallet proof: that is sent once you are
connected (spo party proof send). The others scan it (spo party card scan) or give the
picture to spo party enroll. Your fingerprint is not printed on it, because they must
hear it from you.

Without --for the card is not encrypted, so that two operators who have nothing
of each other need one file each. With --for NAME, a party enrolled already, the
address is sealed so that only NAME can open it.

The first card chooses this device's address: the relay region of the tunnel's
map ([tailcat] derp_map_url, else the default) that is nearest now, or the relay of
your group ([tailcat] relay). The address then stays the same. --new-address makes
another one: the region is chosen again, and the tunnel's shared key, which every card
and invitation holds, is replaced. Use it after either setting changed, when the region
is gone, or after spo party revoke when the party revoked should not keep a working
address (it is not admitted with it). Every party then needs a new card. A running
session keeps the old address until it is started again.

In offline mode, or for an identity without a node key, a card without --for
carries no address.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(stakeKeys) > party.MaxCardStakeKeys {
				return fmt.Errorf("a card holds at most %d stake keys", party.MaxCardStakeKeys)
			}
			o := cardExport{file: args[0], name: name, title: title, stakeKeys: stakeKeys, renew: renew, overwrite: overwrite, noProof: noProof || isPicture(args[0])}
			if err := checkTitle(title); err != nil {
				return err
			}
			if title != "" && !isPicture(args[0]) {
				return errors.New("--title is printed on a picture: name the file like me.svg")
			}
			if life != "" {
				d, err := lifetime(life)
				if err != nil {
					return err
				}
				o.validFor = d
			} else if isPicture(args[0]) && name == "" {
				o.validFor = pictureLife
			}
			needs := []Need{CapClock}
			if name != "" {
				needs = append(needs, needNetwork{})
			}
			if len(stakeKeys) > 0 {
				needs = append(needs, CapAddressMake)
			}
			return a.party(cmd, nil, needs, func(ctx context.Context, r *partyRun) error { return r.exportCard(ctx, o) })
		},
	}
	cmd.Flags().StringVar(&name, "for", "", "seal the card to this enrolled party")
	cmd.Flags().StringArrayVar(&stakeKeys, "stake-key", nil, "share the public stake key of this stake account (repeatable)")
	cmd.Flags().StringVar(&title, "title", "", "a line under your name on a picture, such as your pool or your ADA Handle")
	cmd.Flags().StringVar(&life, "valid-for", "", "how long the card is taken: 4h or 30d (default 7 days, a picture 365d)")
	cmd.Flags().BoolVar(&noProof, "no-proof", false, "leave the standing wallet proof out")
	cmd.Flags().BoolVar(&renew, "new-address", false, "make another address: a new relay region and a new shared key")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace FILE")
	return cmd
}

// cardExport is what a card is made with.
type cardExport struct {
	file, name, title         string
	stakeKeys                 []string
	renew, overwrite, noProof bool
	validFor                  time.Duration
	access                    time.Time // the end of an access card
}

// exportCard makes a card and writes it, as a picture when the name of the file asks for
// one.
func (r *partyRun) exportCard(ctx context.Context, o cardExport) error {
	svc, err := r.linkService()
	if err != nil {
		return err
	}
	l, err := r.kit().Kit.Local(ctx)
	if err != nil {
		return partyIdentityErr(err)
	}
	id := l.Identity()
	l.Destroy()
	content := peerlink.CardContent{ValidFor: o.validFor, AccessUntil: o.access, Title: o.title}
	var to *party.Party
	var dial party.NodeKey
	if o.name != "" {
		p, err := svc.Peer(ctx, o.name)
		if err != nil {
			return partyIdentityErr(err)
		}
		to = &p
		if !o.access.IsZero() { // their own name for themselves: ours for them stays here
			name := []rune(safePlain(to.Identity.Label))
			content.Title = string(name[:min(len(name), party.MaxCardTitle)])
		}
	}
	isNew := false
	noAddress := ""
	switch {
	case to != nil:
	case id.Node == nil:
		noAddress = "this identity has no tailcat node key. " + addNodeHint
	case r.o.Mode == ModeOffline:
		noAddress = "this workspace is offline (spo mode set light or online)"
	}
	if noAddress == "" {
		var addr *secret.Buffer
		if addr, isNew, err = r.ownLinkAddress(ctx, o.renew); err != nil {
			return err
		}
		defer addr.Destroy()
		content.Address = addr
	}
	if to != nil {
		if dial, err = r.kit().Link.DialKey(*to.Identity.Node); err != nil {
			return err
		}
	}
	noProofWhy := "left out (--no-proof)"
	if isPicture(o.file) {
		noProofWhy = "not in a picture. No address of yours is on the card, so it stays good when your wallets change; once you are connected: spo party proof send"
	}
	if !o.noProof {
		if content.Proof, noProofWhy, err = r.standingProof(ctx); err != nil {
			return err
		}
	}
	var shared []string
	for _, n := range o.stakeKeys {
		k, err := stake.PublicKeys{Store: r.s.Store, Addresses: r.env.Addresses, NetworkID: r.env.NetworkID}.Export(ctx, n)
		if err != nil {
			return err
		}
		content.Stake = append(content.Stake, peerlink.StakeOffer{Name: k.Name, Key: k.Envelope})
		shared = append(shared, fmt.Sprintf("    %s  %s\n      four groups to read out: %s", k.Name, k.Address, k.Groups()))
	}
	b, err := svc.ExportCard(ctx, to, content, dial)
	if err != nil {
		return err
	}
	card, err := r.reread(b)
	if err != nil {
		return fmt.Errorf("the card that was made does not read back: %w", err)
	}
	if isPicture(o.file) {
		if b, err = r.a.drawCard(b, card); err != nil {
			return err
		}
	}
	if err := writeCard(o.file, b, o.overwrite); err != nil {
		return err
	}
	w := r.a.d.Out
	fmt.Fprintf(w, "Wrote your link card to %s. It holds no secret key, and is taken until %s. In it:\n", o.file, card.ValidUntil.Format(dayTime))
	fmt.Fprintf(w, "  identity       %s, fingerprint %s\n", strconv.Quote(id.Label), id.Fingerprint())
	switch {
	case content.Address == nil:
		fmt.Fprintf(w, "  link address   NONE: %s\n", noAddress)
	case to != nil:
		fmt.Fprintf(w, "  link address   sealed: only %s can open it\n", to.Name)
	default:
		fmt.Fprintln(w, "  link address   NOT sealed: whoever carries the file can read it, but only parties you enrol are admitted")
	}
	if content.Proof != nil {
		fmt.Fprintln(w, "  wallet proof   yes (it names your wallet key)")
	} else {
		fmt.Fprintf(w, "  wallet proof   none: %s\n", noProofWhy)
	}
	if len(shared) > 0 {
		fmt.Fprintf(w, "  public stake keys (whoever takes one in types its four groups, which you read to them on the call)\n%s\n", strings.Join(shared, "\n"))
	}
	if isNew && o.renew {
		fmt.Fprintln(w, "This device has a new address and a new shared key: every party that holds an older card or an invitation of it needs a new card. Until then a party is reached when this device calls it. Start a running session again.")
	}
	if !o.access.IsZero() {
		fmt.Fprintf(w, "\nThis device lets %s in until %s, and ends it then by itself. To end it now: spo party revoke %s\n", to.Name, o.access.Format(dayTime), to.Name)
	}
	fmt.Fprintln(w, "\nSend the file. Then, on a call (not in the same message), read them the FIRST FOUR groups of the fingerprint.\nThey take the card in with: spo party enroll FILE --as NAME --role ROLE (spo party card import FILE if they enrolled you already).")
	if to != nil && to.Link == nil && o.access.IsZero() {
		fmt.Fprintf(w, "There is no card from %s here yet: ask for one, and import it with: spo party card import FILE\n", to.Name)
	}
	return nil
}

// importCard imports a card and says what follows from it.
func (r *partyRun) importCard(ctx context.Context, file []byte) error {
	svc, err := r.linkService()
	if err != nil {
		return err
	}
	p, err := svc.ImportCard(ctx, file)
	switch {
	case errors.Is(err, peerlink.ErrCardNoAddress) || errors.Is(err, peerlink.ErrCardExpired) || errors.Is(err, peerlink.ErrCardOver) || errors.Is(err, party.ErrCardSignature):
		return err
	case errors.Is(err, party.ErrOldCard):
		return errors.New("this card, or a newer one of the same party, was imported before: nothing was changed")
	case errors.Is(err, peerlink.ErrNotPeer):
		return errors.New("the card is not from an enrolled party: enroll its maker first, with the same file: spo party enroll FILE --as NAME --role ROLE")
	case err != nil:
		return fmt.Errorf("the link card is refused: %w", err)
	}
	fmt.Fprintf(r.a.d.Out, "Imported the link card of %s: this device can reach it and admits it.\nUnless it has a card of yours already, make one: spo party card export FILE --for %s\nThen meet: spo session on both devices.\n", p.Name, p.Name)
	return nil
}

func (a *app) partyCardImportCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "import FILE",
		Short: "Import the link card of an enrolled party",
		Long: `Import the link card of a party that is enrolled here (spo party card export on
the other device, with or without --for). FILE is the card, or a picture of it (SVG,
PNG, JPEG or GIF). The address in it becomes a sealed
record and is never shown. A card that is older than the one imported last is
refused. A party that is not enrolled yet is met with: spo party enroll FILE.
A wallet proof or a stake key in the card is not taken here: see spo party proof
send and spo stake import-key.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, pic, err := a.readCardFile(args[0])
			if err != nil {
				return err
			}
			if _, _, ok := peerlink.SplitCard(raw); !ok {
				return fmt.Errorf("%s: %w (an identity document is enrolled with: spo party enroll; an invitation is read with: spo inbox import)", args[0], peerlink.ErrNotCard)
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				if pic.is {
					c, err := r.reread(raw)
					if err != nil {
						return fmt.Errorf("the link card is refused: %w", err)
					}
					said, err := a.checkPicture(pic, raw, c)
					if err != nil {
						return err
					}
					fmt.Fprintf(a.d.Out, "The card says: %s.\nPicture: %s.\n", cardLine(c), said)
				}
				return r.importCard(ctx, raw)
			})
		},
	}
}

func (a *app) partyCardListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show with which enrolled parties link cards were exchanged",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				svc, err := r.linkService()
				if err != nil {
					return err
				}
				ro, err := svc.Roster(ctx)
				if err != nil {
					return partyIdentityErr(err)
				}
				w := a.d.Out
				if len(ro.Peers) == 0 {
					fmt.Fprintln(w, "No active enrolled party has a tailcat node key.")
				}
				for _, p := range ro.Peers {
					state := "card imported"
					switch {
					case p.Dial == (party.NodeKey{}) && p.HasAddress:
						state = "invitation only: it cannot connect to this device until you import its card"
					case p.Dial == (party.NodeKey{}):
						state = "no card: ask for one"
					}
					fmt.Fprintf(w, "%s  %s\n", strconv.Quote(p.Name), state)
				}
				return nil
			})
		},
	}
}

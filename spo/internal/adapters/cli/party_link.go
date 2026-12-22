package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// LinkOps builds the peer link (ADR 0016 decision 4). The composition root
// supplies it; nil functions mean a build without it.
type LinkOps struct {
	// Registry is the party registry with the change a link card makes.
	Registry peerlink.Linker
	// NewAddress chooses this device's address (the nearest relay region of the
	// map) from its two sealed keys. It starts no tunnel and stores nothing.
	NewAddress func(ctx context.Context, derpMapURL string) (*secret.Buffer, error)
	// DialKey is the public key this device dials the peer with that listen key
	// under.
	DialKey func(peer party.NodeKey) (party.NodeKey, error)
	// CheckAddress refuses an address that does not lead to the node key, or that
	// names a relay this device should not contact. derpMapURL is the operator's
	// own setting: only a map served from this computer admits a loopback relay.
	CheckAddress func(derpMapURL string, address []byte, node party.NodeKey) error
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
}

func (r *partyRun) linkService() (peerlink.Service, error) {
	k := r.kit()
	if k.Link.Registry == nil || k.Link.Start == nil {
		return peerlink.Service{}, errors.New("this build has no peer link")
	}
	_, derp := r.tailcatSettings()
	check := func(address []byte, node party.NodeKey) error { return k.Link.CheckAddress(derp, address, node) }
	return peerlink.Service{Store: r.s.Store, Parties: k.Link.Registry, Replay: k.Replay, Kit: k.Kit, Clock: r.env.Clock,
		Guard: secret.TryTake, CheckAddress: check}, nil
}

// ownLinkAddress opens this device's link address, choosing and storing one when
// there is none or when renew asks for another. The caller destroys it.
func (r *partyRun) ownLinkAddress(ctx context.Context, renew bool) (addr *secret.Buffer, isNew bool, err error) {
	if _, err := r.nodeKey(ctx, false); err != nil {
		return nil, false, err
	}
	if !renew {
		if addr, err = r.openSecret(ctx, peerport.OwnAddress); !errors.Is(err, ports.ErrNotFound) {
			return addr, false, err
		}
	}
	psk := ports.NamedRef{Name: "local", Kind: ports.TailcatPSK}
	k, err := r.kit().Tailcat.NewNodeKey() // 32 random bytes: a pre-shared key is one too
	if err != nil {
		return nil, false, err
	}
	defer k.Destroy()
	if err := r.s.Store.Update(ctx, func(w ports.NamedWriter) error {
		if ok, err := w.Exists(psk); err != nil || ok {
			return err
		}
		return w.PutSecret(psk, k)
	}); err != nil {
		return nil, false, err
	}
	_, derp := r.tailcatSettings()
	nctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if addr, err = r.kit().Link.NewAddress(nctx, derp); err != nil {
		return nil, false, fmt.Errorf("choosing this device's relay region: %w", err)
	}
	if err := r.s.Store.Update(ctx, func(w ports.NamedWriter) error { return w.PutSecret(peerport.OwnAddress, addr) }); err != nil {
		addr.Destroy()
		return nil, false, err
	}
	return addr, true, nil
}

// startLink brings the peer link up for a command: the one place where the Mail
// commands (issue #35) get a peerport.Link. The caller closes it, and an error of
// Close is the command's error: a tunnel that did not stop must reach the exit
// status (concern T9).
func (r *partyRun) startLink(ctx context.Context, onFault func(error)) (peerport.Link, error) {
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
	return r.kit().Link.Start(ctx, LinkConfig{Directory: svc, DERPMapURL: derp, OnFault: onFault})
}

func (a *app) partyCardCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "card",
		Short: "Link cards: let two enrolled parties reach each other directly",
		Long: `Two parties that enrolled each other exchange one link card each. A card holds
the address of the device that made it and the key that device will dial the
recipient under. It is encrypted to the recipient and signed; nobody else can
open it, and it says nothing else to whoever carries it. With both cards
imported, either device can open the connection, and only the two of them.

The whole exchange, with three files:

  A: spo party export a.id
  B: spo party enroll a.id --as alice --role ...   (and type A's groups)
  B: spo party card export b.card --for alice
  A: spo party enroll b.card --as bob --role ...   (and type B's groups)
  A: spo party card export a.card --for bob
  B: spo party card import a.card

A card file holds its maker's identity document too, so enroll takes it, and
imports the card in the same step. Parties that are enrolled already, with an
invitation of an earlier version for one, need only the cards: export, import,
on each side. Then meet with spo session on both devices.

Such an invitation keeps working with the older spo party connect.

Both identities need a tailcat node key: spo party init makes one, except in
offline mode or with --tailcat=false; spo party rotate --tailcat adds one later.`,
	}
	c.AddCommand(a.partyCardExportCommand(), a.partyCardImportCommand(), a.partyCardListCommand())
	return c
}

func (a *app) partyCardExportCommand() *cobra.Command {
	var name string
	var renew, overwrite bool
	cmd := &cobra.Command{
		Use:   "export FILE --for NAME [--new-address] [--overwrite]",
		Short: "Write this device's link card for one enrolled party",
		Long: `Write the link card for the enrolled party NAME to FILE. Import it there within
7 days. A card for one party is useless to another: make one for each.

The first card chooses this device's address: the relay region of the tunnel's
map ([tailcat] derp_map_url, else the default) that is nearest now. The address
then stays the same. --new-address chooses again, after derp_map_url changed
or when the region is gone; every party then needs a new card.

Not available in offline mode.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if name == "" {
				return errors.New("--for NAME is required: the enrolled party that will import the card")
			}
			return a.party(cmd, nil, []Need{CapClock, needNetwork{}}, func(ctx context.Context, r *partyRun) error {
				svc, err := r.linkService()
				if err != nil {
					return err
				}
				p, err := svc.Peer(ctx, name)
				if err != nil {
					return partyIdentityErr(err)
				}
				addr, isNew, err := r.ownLinkAddress(ctx, renew)
				if err != nil {
					return err
				}
				defer addr.Destroy()
				dial, err := r.kit().Link.DialKey(*p.Identity.Node)
				if err != nil {
					return err
				}
				b, err := svc.ExportCard(ctx, p, addr, dial)
				if err != nil {
					return err
				}
				flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
				if overwrite {
					flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
				}
				f, err := os.OpenFile(args[0], flags, 0o600)
				if err != nil {
					return fmt.Errorf("%w (use --overwrite to replace it)", err)
				}
				if _, err = f.Write(b); err != nil {
					f.Close()
					return err
				}
				if err := f.Close(); err != nil {
					return err
				}
				w := a.d.Out
				fmt.Fprintf(w, "Wrote the link card for %s to %s. Only %s can open it, within 7 days: spo party card import FILE.\n", p.Name, args[0], p.Name)
				if isNew && renew {
					fmt.Fprintln(w, "This device has a new address: every party that holds an older card of it needs a new one.")
				}
				if p.Link == nil {
					fmt.Fprintf(w, "There is no card from %s here yet: ask for one, and import it with: spo party card import FILE\n", p.Name)
				}
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&name, "for", "", "the enrolled party the card is for")
	cmd.Flags().BoolVar(&renew, "new-address", false, "choose this device's relay region again")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace FILE")
	return cmd
}

// readCardFile reads a card file (or an identity document) with a bound.
func readCardFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, peerlink.MaxCardFile+1))
	if err == nil && len(b) > peerlink.MaxCardFile {
		err = fmt.Errorf("%s is larger than a link card may be", path)
	}
	return b, err
}

// importCard imports a card and says what follows from it.
func (r *partyRun) importCard(ctx context.Context, file []byte) error {
	svc, err := r.linkService()
	if err != nil {
		return err
	}
	p, err := svc.ImportCard(ctx, file)
	switch {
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
		Long: `Import a link card made for this device (spo party card export FILE --for NAME
on the other one). Its maker must be enrolled here. The address in it becomes a
sealed record and is never shown. A card that is older than the one imported
last is refused.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := readCardFile(args[0])
			if err != nil {
				return err
			}
			if _, _, ok := peerlink.SplitCard(raw); !ok {
				return fmt.Errorf("%s: %w (an identity document is enrolled with: spo party enroll; an invitation is read with: spo inbox import)", args[0], peerlink.ErrNotCard)
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error { return r.importCard(ctx, raw) })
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

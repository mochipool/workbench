package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/app/relayadmin"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/ports/relayport"
)

// RelayOps runs a group's own relay (ADR 0016 decision 4). It works on a directory
// that holds one file and no workspace. The composition root supplies it.
type RelayOps struct {
	Certificate relayport.Certifier
	File        func(dir string) relayport.File
	Serve       func(ctx context.Context, c RelayServe) error
}

// RelayServe is one run of the relay.
type RelayServe struct {
	Dir                string
	State              relay.State
	Listen, STUNListen string
	Ready              func(tcp, udp net.Addr)
	Log                func(string)
}

func (a *app) relayCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "relay",
		Short: "Run your group's own relay, so that no public one carries your tunnels",
		Long: `Two devices that find no direct way to each other pass their packets through a
relay. Without this command that is a public one of Tailscale. A group can run its
own instead, with this same binary, on any machine that everybody can reach.

A relay is not a server for your mail: it stores nothing, and what it passes on is
encrypted between the two devices. It does see which device talks to which, from
which network address, when and how much. It serves only the tunnel keys that you
admit. When it is down, devices wait and try again.

On the machine that runs it (no workspace and no passphrase is needed there):

  spo -C DIR relay init --host relay.example.org     prints the relay's address
  spo -C DIR relay allow PASS --as alice             for the pass of each member
  spo -C DIR relay serve

Each member, in their own workspace:

  1. writes the address in config.toml:  [tailcat]
                                      relay = "spo-relay://..."
  2. makes a new address and new cards:  spo party card export FILE --new-address
  3. gives you a pass, again after each enrolment:  spo relay pass FILE
  4. checks it:  spo relay check

See docs/how-to/run-a-private-relay.md.`,
	}
	c.AddCommand(a.relayInitCommand(), a.relayShowCommand(), a.relayAllowCommand(), a.relayDenyCommand(), a.relayServeCommand(), a.relayPassCommand(), a.relayCheckCommand())
	return c
}

// relayAdmin is the relay of the directory of -C.
func (a *app) relayAdmin() (relayadmin.Service, error) {
	if a.d.Relay.Serve == nil {
		return relayadmin.Service{}, errors.New("this build has no relay")
	}
	return relayadmin.Service{File: a.d.Relay.File(a.workspace), Certificate: a.d.Relay.Certificate}, nil
}

func (a *app) relayInitCommand() *cobra.Command {
	var host string
	var port, stun int
	cmd := &cobra.Command{
		Use:   "init --host HOST [--port N] [--stun-port N]",
		Short: "Make a relay in this directory, and print its address",
		Long: `Make the relay's certificate and write relay.json in the directory of -C, which
is made if it is not there. HOST is the name or the IPv4 address under which every
member reaches this machine, and the ports are those they connect to: 443 over TCP
is the one that most networks let out, and 3478 over UDP helps devices to find a
direct way.

The address that is printed carries the hash of the certificate, so members trust
this relay and no certificate authority. HOST and the ports are part of the address
of every member: when they change, each makes new cards.

relay.json is not encrypted, because a relay starts again after a reboot without
you. It holds the private key of the certificate, which opens no message. Whoever
takes it can stand in for the relay.`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			admin, err := a.relayAdmin()
			if err != nil {
				return err
			}
			at, err := admin.Init(host, port, stun)
			if err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "Made a relay in %s. Its address, for every member:\n\n", a.workspace)
			relayLines(a.d.Out, at)
			fmt.Fprintln(a.d.Out, "\nIt admits nobody yet: spo relay allow PASS --as NAME for the pass of each member.")
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "the DNS name or IPv4 address under which members reach this machine (required)")
	cmd.Flags().IntVar(&port, "port", relay.DefaultPort, "the TCP port that members connect to")
	cmd.Flags().IntVar(&stun, "stun-port", relay.DefaultSTUNPort, "the UDP port that members ask for their own address (STUN)")
	cmd.MarkFlagRequired("host")
	return cmd
}

func relayLines(w io.Writer, a relay.Address) {
	fmt.Fprintf(w, "[tailcat]\nrelay = %q\n", a.String())
}

func (a *app) relayShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the relay's address and its members",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			admin, err := a.relayAdmin()
			if err != nil {
				return err
			}
			s, err := admin.File.Load()
			if err != nil {
				return err
			}
			w := a.d.Out
			relayLines(w, s.Address)
			fmt.Fprintf(w, "\n%d member(s):\n", len(s.Members))
			for _, m := range s.Members {
				fmt.Fprintf(w, "  %s  %d tunnel key(s)\n", m.Name, len(m.Keys))
			}
			return nil
		},
	}
}

func (a *app) relayAllowCommand() *cobra.Command {
	var name string
	cmd := &cobra.Command{
		Use:   "allow PASS --as NAME",
		Short: "Admit a member, or take a new pass of one",
		Long: `Admit the tunnel keys of a pass file, which the member made with spo relay pass.
A new pass of NAME replaces the old one. NAME is your own word for the member. A
relay that runs takes the change within seconds.

A pass is not signed: take it from the member over a way you trust, as you do for a
card. Somebody whose pass you admit by mistake can use the relay, and nothing else:
each device still talks only to the parties that it enrolled.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			admin, err := a.relayAdmin()
			if err != nil {
				return err
			}
			b, err := readAtMost(args[0], relay.MaxPassBytes)
			if err != nil {
				return err
			}
			p, replaced, err := admin.Allow(name, b)
			if err != nil {
				return err
			}
			verb := "Admitted"
			if replaced {
				verb = "Replaced the pass of"
			}
			fmt.Fprintf(a.d.Out, "%s %s: %d tunnel key(s). The pass calls its maker %s, which nobody checked.\n", verb, name, len(p.Keys), safeText(p.Label))
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "as", "", "your name for the member (required)")
	cmd.MarkFlagRequired("as")
	return cmd
}

func readAtMost(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, err
}

func (a *app) relayDenyCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "deny NAME",
		Short: "Stop admitting a member",
		Long: `Take a member's pass away. A relay that runs ends every connection within seconds,
and those still admitted come back by themselves.

The keys with which NAME calls the other members are in their passes, and the relay
cannot tell which they are. So each member who revokes NAME (spo party revoke) then
gives you a new pass. Until they do, NAME can hold a connection to this relay and
reach nobody who has revoked it.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			admin, err := a.relayAdmin()
			if err != nil {
				return err
			}
			if err := admin.Deny(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "%s is no longer a member. The members who revoke it on their devices each give you a new pass (spo relay pass FILE): theirs still admit the keys it calls them with.\n", args[0])
			return nil
		},
	}
}

func (a *app) relayServeCommand() *cobra.Command {
	var listen, stun string
	cmd := &cobra.Command{
		Use:   "serve [--listen ADDR] [--stun-listen ADDR]",
		Short: "Run the relay until it is stopped",
		Long: `Run the relay of this directory. It needs no workspace, asks nothing and stores
nothing, so a service manager can start it after a reboot. It serves its members
only; spo relay allow and deny take effect while it runs.

By default it binds the ports of its address on every interface. Behind a router
that forwards other ports, name the ones of this machine with --listen and
--stun-listen. A port below 1024 needs the right to bind it (a systemd unit is in
docs/how-to/run-a-private-relay.md).

Its log says when it starts, when the members change, and that unknown keys were
refused. It never says who is connected to whom.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			admin, err := a.relayAdmin()
			if err != nil {
				return err
			}
			s, err := admin.File.Load()
			if err != nil {
				return err
			}
			if listen == "" {
				listen = ":" + strconv.Itoa(s.Address.Port)
			}
			if stun == "" {
				stun = ":" + strconv.Itoa(s.Address.STUN)
			}
			say := func(line string) {
				fmt.Fprintf(a.d.Out, "%s  %s\n", time.Now().UTC().Format(time.DateTime), safePlain(line))
			}
			err = a.d.Relay.Serve(cmd.Context(), RelayServe{Dir: a.workspace, State: s, Listen: listen, STUNListen: stun, Log: say,
				Ready: func(tcp, udp net.Addr) {
					fmt.Fprintf(a.d.Out, "The relay is ready on %s (TCP) and %s (UDP) for %d member(s), %d tunnel key(s). Ctrl-C ends it.\n", tcp, udp, len(s.Members), len(s.Allowed()))
				}})
			if err != nil {
				return err
			}
			fmt.Fprintln(a.d.Out, "The relay stopped.")
			return nil
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "", "the TCP address to bind, such as :8443 or 192.0.2.7:443 (default: the port of the relay's address)")
	cmd.Flags().StringVar(&stun, "stun-listen", "", "the UDP address to bind for STUN (default: the STUN port of the relay's address)")
	return cmd
}

// relayKeys are the keys of this device's pass.
func (r *partyRun) relayKeys(ctx context.Context) (peerlink.RelayKeys, error) {
	svc, err := r.linkService()
	if err != nil {
		return peerlink.RelayKeys{}, err
	}
	k, err := svc.RelayKeys(ctx)
	if errors.Is(err, peerlink.ErrNoNode) {
		return k, errors.New("this identity has no tailcat node key. " + addNodeHint)
	}
	return k, partyIdentityErr(err)
}

func (a *app) relayPassCommand() *cobra.Command {
	var overwrite bool
	cmd := &cobra.Command{
		Use:   "pass FILE [--overwrite]",
		Short: "Write the pass that lets your peers reach this device through a private relay",
		Long: `Write to FILE the public tunnel keys that a private relay must admit so that this
device can be reached there: its own, and the one that each party you enrolled dials
it under. Give the file to whoever runs the relay (spo relay allow FILE --as NAME).

Make a new one after each enrolment, revocation or accepted new identity: until the
relay has it, a party that is not in it cannot call you there. Make one as well after
spo party rotate --tailcat: the old pass admits the key that you replaced, not the new.

The pass holds no secret and names nobody. It does say how many parties you have.
It is not signed, so hand it over as you do a card.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				k, err := r.relayKeys(ctx)
				if err != nil {
					return err
				}
				p, err := k.Pass()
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
				_, err = f.Write(p.Encode())
				if err := errors.Join(err, f.Close()); err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "Wrote your relay pass to %s. Parties that can then call this device there: %d.\n", args[0], len(k.Callers))
				for _, c := range k.Callers {
					fmt.Fprintf(a.d.Out, "  %s\n", safePlain(c.Name))
				}
				fmt.Fprintln(a.d.Out, "Give it to whoever runs the relay. After each enrolment, revocation or new identity (yours with spo party rotate --tailcat, or one you accept), make a new one.")
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "replace FILE if it exists")
	return cmd
}

func (a *app) relayCheckCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Ask the private relay whether it admits this device and its peers",
		Long: `Connect to the relay of config.toml ([tailcat] relay) with each key of this device's
pass, one after the other, and say which it admits. It sends no message. A session
that runs beside it may lose a few packets, which are sent again.

The command fails when a key is not admitted.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.party(cmd, nil, []Need{CapClock, needNetwork{}}, func(ctx context.Context, r *partyRun) error {
				if t := r.o.Config.Tailcat; t == nil || t.Relay == "" {
					return errors.New("config.toml names no relay of your own: add relay = \"spo-relay://...\" to [tailcat]")
				}
				if r.kit().Link.CheckRelay == nil {
					return errors.New("this build has no relay")
				}
				_, addr := r.tailcatSettings()
				k, err := r.relayKeys(ctx)
				if err != nil {
					return err
				}
				missing := 0
				for i := range len(k.Callers) + 1 {
					var peer *party.NodeKey
					who := "this device"
					if i > 0 {
						c := k.Callers[i-1]
						peer, who = &c.Listen, "the calls of "+safePlain(c.Name)
					}
					cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
					err := r.kit().Link.CheckRelay(cctx, addr, peer)
					cancel()
					switch {
					case errors.Is(err, relay.ErrNotAdmitted):
						missing++
						fmt.Fprintf(a.d.Out, "NOT admitted  %s\n", who)
					case err != nil:
						return err
					default:
						fmt.Fprintf(a.d.Out, "admitted      %s\n", who)
					}
				}
				if missing > 0 {
					return fmt.Errorf("the relay does not admit %d of %d key(s): make a new pass (spo relay pass FILE) and give it to whoever runs the relay", missing, len(k.Callers)+1)
				}
				return nil
			})
		},
	}
}

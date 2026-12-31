package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	appcustody "github.com/mochipool/workbench/spo/internal/app/custody"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

func (a *app) initCommand() *cobra.Command {
	var (
		network          string
		mode             string
		rkFD             int
		yes              bool
		policy           string
		recDev           string
		recPin           = -1
		yesStr           bool
		removeUnfinished bool
	)
	cmd := &cobra.Command{
		Use:   "init --network <mainnet|preprod|preview> [--mode online|light|offline]",
		Short: "Create a sealed workspace in the workspace directory",
		Long: `Create workspace.spo (the sealed store) and config.toml (non-secret settings).

The passphrase is asked for twice without echo, or read from --passphrase-fd.
A recovery key is shown once: write it down, then type back its last group.
With --passphrase-fd and --recovery-key-fd the key is written to that
descriptor instead and nothing is shown.

--policy hardware or strict creates the workspace under that unlock policy at
once (ADR 0011): no passphrase is asked, authenticators are enrolled instead
(--fido2-device, and for hardware --recovery-device, each with its own PIN:
--fido2-pin-fd, --recovery-pin-fd). The workspace is first created with a random
passphrase and recovery key that exist only in this process and are destroyed
when the rotation to the policy has committed; if anything fails the files
created by this run are removed. While it runs, the file workspace.spo.init-pending
marks the workspace as unfinished. A run that was killed before the rotation
committed leaves an unopenable workspace.spo (its passphrase is gone): the next
init finds the marker and removes the leftover only after you confirm
(--remove-unfinished, or answer y).

Without --mode, at a terminal, you are asked which mode. Without a terminal, or
with --passphrase-fd or --yes, the mode is offline.

Mode light names Koios, a third-party service, as the chain provider and asks
you to confirm that first. Mode offline configures no provider, and is the one
mode without sessions with peers.

With one computer and no backup, nothing can be recovered when that computer is
lost or broken: make one with spo store backup, and keep it somewhere else.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if a.upstream {
				return errors.New("init creates a sealed workspace; --upstream-layout does not apply")
			}
			// SPO_NETWORK and SPO_MODE stand in for the flags
			if cfg, err := a.d.Config.Load(a.workspace); err == nil && network == "" && !a.settingsThere() {
				network = cfg.Network
				if !cmd.Flags().Changed("mode") {
					mode = cfg.Mode
				}
			}
			// a person at a terminal who did not name the network is asked it
			if network == "" && !yes && !a.passphraseFDSet() && !cmd.Flags().Changed("recovery-key-fd") {
				var err error
				if network, err = a.askNetwork(ctx); err != nil {
					return err
				}
			}
			if network == "" {
				return errors.New("--network is required (mainnet, preprod or preview)")
			}
			preset, err := a.requirePreset(network)
			if err != nil {
				return err
			}
			switch mode {
			case ModeOnline, ModeLight, ModeOffline:
			default:
				return fmt.Errorf("--mode %q is not one of online, light, offline", mode)
			}
			switch policy {
			case "", "standard":
				policy = "standard"
			case "hardware", "strict":
				if a.d.Factors == nil {
					return errors.New("this binary has no FIDO2 factor source (the libfido2 tools are not in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
				}
				if policy == "hardware" && (recDev == "" || recDev == a.fido2Device) {
					return errors.New("--policy hardware needs two different authenticators: --fido2-device for the daily one and --recovery-device for the recovery composite")
				}
				if policy == "strict" && !yesStr {
					return errors.New("strict has no recovery key: if the authenticator is lost the workspace is lost. Add --yes-strict to go on")
				}
			default:
				return fmt.Errorf("--policy %q is not one of standard, hardware, strict", policy)
			}
			if cmd.Flags().Changed("recovery-key-fd") {
				if policy == "standard" && !a.passphraseFDSet() {
					return errors.New("--recovery-key-fd needs --passphrase-fd: the recovery key is only taken off the terminal for non-interactive use")
				}
			} else {
				rkFD = -1
			}
			if a.d.InitFiles == nil {
				return errors.New("this build cannot make a workspace")
			}
			create := appcustody.Create{Files: a.d.InitFiles(a.workspace), Sealed: a.d.Sealed, Dir: a.workspace, File: a.workspaceFile(), Clock: a.clock()}
			if err := create.MakeRoom(ctx, func(ctx context.Context) (bool, error) { return a.confirmUnfinished(ctx, removeUnfinished) }); err != nil {
				return err
			}

			cfg := WorkspaceConfig{Network: preset.Name, Mode: mode}
			// A person at a terminal who did not say which mode is asked: the default,
			// offline, is the one mode without sessions, and nothing else says so
			// before it is too late. A script (a passphrase descriptor, --yes, no
			// terminal) gets the default, as before.
			if !cmd.Flags().Changed("mode") && !yes && !a.passphraseFDSet() && !cmd.Flags().Changed("recovery-key-fd") {
				if mode, err = a.askMode(ctx); err != nil {
					return err
				}
				cfg.Mode = mode
			}
			if mode == ModeLight {
				ok, err := a.confirmProvider(cmd, "koios", preset.KoiosURL, yes)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("no provider was confirmed, so no light-mode workspace was created; use --mode offline, or run init again and answer y")
				}
				cfg.Koios = &KoiosConfig{URL: preset.KoiosURL}
			}

			var pass *secret.Buffer
			if policy == "standard" {
				pass, err = a.newPassphrase(ctx, a.passFD, "--passphrase-fd")
			} else {
				// the workspace starts with a random passphrase nobody sees; the rotation
				// below replaces every slot
				pass, err = secret.Fill(32, func(dst []byte) error { _, e := rand.Read(dst); return e })
				if err == nil {
					defer a.destroyPINs()
				}
			}
			if err != nil {
				return err
			}
			defer pass.Destroy()

			n := appcustody.NewWorkspace{
				Settings:   func() error { return a.d.Config.Create(a.workspace, cfg) },
				Passphrase: pass, Policy: policy, KeyWasShown: rkFD < 0,
				Tell: func(made bool) { a.tellCreated(made, cfg, policy) },
				Deliver: func(ctx context.Context, key *secret.Buffer, uncertain bool) error {
					return a.deliverRecoveryKeyMode(ctx, key, rkFD, uncertain)
				},
			}
			if policy != "standard" {
				n.Daily = a.factorOpen()
				n.Recovery = FactorOpen{Source: a.d.Factors, Device: recDev, Notify: func(m string) { fmt.Fprintln(a.d.Err, m) },
					PIN: a.pinCallback("recovery", func() string { return recDev }, func() int { return recPin }, false)}
			}
			err = create.Run(ctx, n)
			var unsettled *appcustody.UnsettledError
			if errors.As(err, &unsettled) {
				return &explained{msg: unsettled.Error(), err: err} // it has its own advice
			}
			if err != nil {
				return err
			}
			a.printFirstSteps(cfg.Mode)
			return nil
		},
	}
	cmd.Flags().StringVar(&network, "network", "", "mainnet, preprod or preview")
	cmd.Flags().StringVar(&mode, "mode", ModeOffline, "online (a node socket: spo provider set node), light (Koios) or offline (no network, no sessions); asked at a terminal when not given")
	cmd.Flags().IntVar(&rkFD, "recovery-key-fd", -1, "write the recovery key to this inherited pipe or socket (never a file) instead of showing it (needs --passphrase-fd)")
	cmd.Flags().StringVar(&policy, "policy", "standard", "unlock policy: standard (passphrase and recovery key), hardware (FIDO2 authenticators; needs --fido2-device and --recovery-device) or strict (one authenticator, no recovery key)")
	cmd.Flags().StringVar(&recDev, "recovery-device", "", "the second authenticator of the recovery composite (--policy hardware)")
	cmd.Flags().IntVar(&recPin, "recovery-pin-fd", -1, "read the PIN of the recovery authenticator from this file descriptor")
	cmd.Flags().BoolVar(&yesStr, "yes-strict", false, "accept that a strict workspace has no recovery key")
	cmd.Flags().BoolVar(&removeUnfinished, "remove-unfinished", false, "confirm the removal of the unfinished workspace an interrupted `init --policy hardware|strict` left (see the marker "+initPendingFile+")")
	cmd.Flags().BoolVar(&yes, "yes", false, "answer yes to the provider confirmation (the statement is still printed)")
	return cmd
}

// modeQuestion is what init asks a person who gave no --mode.
const modeQuestion = `Which mode? It can be changed later with: spo mode set
  1  offline  for an air-gapped computer: nothing is ever sent over a network, so
              there are no sessions with peers (you exchange files)
  2  light    asks a public provider (Koios; or Demeter) about the chain; sessions
              with peers work
  3  online   asks your own Cardano node; sessions with peers work
`

// askMode asks for the mode. There is no default: an empty or unknown answer is
// asked again, and after three of them nothing is created. Without a terminal
// the mode stays offline, as it always was.
//
// spec: SPO-Xcustody-IF-012
func (a *app) askMode(ctx context.Context) (string, error) {
	fmt.Fprint(a.d.Out, modeQuestion)
	for range 3 {
		ans, err := a.term.ReadLine(ctx, "Mode [offline/light/online]: ")
		if errors.Is(err, ErrNoTerminal) {
			return ModeOffline, nil
		}
		if err != nil {
			return "", err
		}
		switch strings.ToLower(strings.TrimSpace(ans)) {
		case "1", ModeOffline:
			return ModeOffline, nil
		case "2", ModeLight:
			return ModeLight, nil
		case "3", ModeOnline:
			return ModeOnline, nil
		}
		fmt.Fprintln(a.d.Out, "Answer offline, light or online.")
	}
	return "", errors.New("no mode was chosen, so no workspace was created: run init again, or give --mode")
}

// askNetwork asks which network. There is no default. Without a terminal, or
// after three answers that are none of the three, it returns "".
func (a *app) askNetwork(ctx context.Context) (string, error) {
	fmt.Fprintln(a.d.Out, "Which network? mainnet is real money; preprod and preview are test networks.")
	for range 3 {
		ans, err := a.term.ReadLine(ctx, "Network [mainnet/preprod/preview]: ")
		if errors.Is(err, ErrNoTerminal) {
			break
		}
		if err != nil {
			return "", err
		}
		switch n := strings.ToLower(strings.TrimSpace(ans)); n {
		case "mainnet", "preprod", "preview":
			return n, nil
		}
		fmt.Fprintln(a.d.Out, "Answer mainnet, preprod or preview.")
	}
	return "", nil
}

// initPendingFile marks a policy init that has not committed its rotation yet.
const initPendingFile = string(custodyport.InitMarker)

func (a *app) confirmUnfinished(ctx context.Context, confirmed bool) (bool, error) {
	ok, err := a.confirm(ctx, fmt.Sprintf("An earlier `init --policy hardware|strict` in %s was interrupted before it finished: %s is its unfinished first workspace, made with a random passphrase that no longer exists, so nothing can open it and it holds no keys. Remove it and start again?", a.workspace, WorkspaceFile), confirmed)
	if err != nil {
		return false, fmt.Errorf("%w (an interrupted init left %s; to remove it pass --remove-unfinished)", err, WorkspaceFile)
	}
	return ok, nil
}

// tellCreated says that the workspace is made, or that nobody knows whether it is.
func (a *app) tellCreated(made bool, cfg WorkspaceConfig, policy string) {
	switch {
	case !made:
		fmt.Fprintln(a.d.Out, "WARNING: the workspace could not confirm whether the policy change was stored. The recovery key below is valid ONLY IF it took effect.")
	case policy == "standard":
		fmt.Fprintf(a.d.Out, "Created workspace in %s: network %s, mode %s.\n", a.workspace, cfg.Network, cfg.Mode)
	default:
		fmt.Fprintf(a.d.Out, "Created workspace in %s: network %s, mode %s, policy %s.\n", a.workspace, cfg.Network, cfg.Mode, policy)
		if n := noCheckpointKeyNotice(policy); n != "" {
			fmt.Fprintln(a.d.Out, n)
		}
	}
}

func (a *app) configPath() string { return a.workspace + string(os.PathSeparator) + configFile }

// settingsThere: the workspace directory has a settings file, by its name now or before.
func (a *app) settingsThere() bool {
	return exists(a.configPath()) || exists(a.workspace+string(os.PathSeparator)+"spo.toml")
}

// providerStatement says what a chain provider learns (ADR 0006).
func providerStatement(name, url string) string {
	return fmt.Sprintf(`Provider: %s at %s

This is a third-party service, not run by you. With it configured, every
query tells it which pools, addresses and stake addresses you are interested
in, every transaction you submit through it, and the network address your
requests come from. It never receives your keys or your passphrase.

Its answers cannot be checked here. The tool treats a failed or unreadable
answer as "unknown", never as "nothing found", and stops where a wrong answer
could do harm.
`, name, url)
}

// confirmProvider prints the privacy statement and asks the operator to
// confirm. The default is no.
func (a *app) confirmProvider(cmd *cobra.Command, name, url string, yes bool) (bool, error) {
	fmt.Fprint(a.d.Out, providerStatement(name, url))
	return a.confirm(cmd.Context(), fmt.Sprintf("Use %s for this workspace?", name), yes)
}

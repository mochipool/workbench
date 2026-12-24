package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

// unlockCheckCommand asks for the credential of the workspace and fails when it
// is wrong. The TUI's lock screen runs it; it shows nothing of the workspace and
// changes nothing. It takes no turn of the program's shared workspace, so that a
// command that waits for an answer behind the lock cannot hold the unlock up.
//
// spec: SPO-Xmail-SEC-014
func (a *app) unlockCheckCommand() *cobra.Command {
	c := &cobra.Command{
		Use:    "unlock-check",
		Short:  "Ask for the workspace credential and check it (the TUI's lock screen)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			defer a.destroyPINs()
			return a.checkCredential(cmd.Context())
		},
	}
	markRecoveryComposite(c)
	return c
}

func (a *app) checkCredential(ctx context.Context) error {
	// the workspace a session of this program holds open
	if a.d.Shared != nil {
		var held *session
		var unlock string
		if err := a.d.Shared.use(func(l *liveDesk) error {
			held, unlock = l.r.s, l.r.a.unlock
			return nil
		}); err == nil {
			if held.factorSession {
				if a.unlock == "" {
					a.unlock = unlock
				}
				ra, ok := held.Sealed.(FactorReauth)
				if !ok {
					return errors.New("this workspace unlocks through factors, and they cannot be asked again here: quit and start spo again")
				}
				return ra.Reauthenticate(ctx, a.factorOpen())
			}
			p, err := a.readPassphrase(ctx)
			if err != nil {
				return err
			}
			defer p.Destroy()
			if !equalSecrets(held.Pass, p) {
				return ErrWrongPassphrase
			}
			return nil
		}
	}
	path := a.workspaceFile()
	if a.lay == nil && a.d.State.Resolve != nil {
		pl, err := a.d.State.Resolve(a.storeFlag, a.workspace)
		if err != nil {
			return err
		}
		if pl != nil {
			if f, here := pl.OnThisComputer(); here {
				path = f
			} else {
				st, err := pl.Open(ctx, StateRequest{Note: func(m string) { fmt.Fprintln(a.d.Err, m) }})
				if err != nil {
					return err
				}
				defer st.Close(ctx)
				path = st.File()
			}
		}
	}
	if !exists(path) {
		return errors.New("there is no workspace here to check the credential against")
	}
	factors, err := a.choice().ForFile(path)
	if err != nil {
		return err
	}
	if factors {
		if a.d.Sealed.VerifyFileFactors == nil {
			return errors.New("this build cannot check factors")
		}
		_, err = a.d.Sealed.VerifyFileFactors(path, a.factorOpen(), false)
		return err
	}
	p, err := a.readPassphrase(ctx)
	if err != nil {
		return err
	}
	defer p.Destroy()
	_, err = a.d.Sealed.VerifyFile(path, p)
	return err
}

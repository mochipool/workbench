package custody

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

const (
	sealed   = custodyport.SealedFile
	settings = custodyport.SettingsFile
	marker   = custodyport.InitMarker
)

// Create makes a workspace in a directory that holds none. Under another policy than
// standard it is made with a passphrase and a recovery key that nobody sees and then
// rotated; until the rotation has committed the marker names it as unfinished. What a
// run made it takes back when it fails. It never replaces a workspace, and it removes
// one only when that is, by the marker and by the file, the first workspace of a run
// that was interrupted, and the operator says so.
type Create struct {
	Files  custodyport.NewWorkspaceFiles
	Sealed custodyport.SealedOps
	Dir    string // as the operator names it
	File   string // the path of the sealed file
	Clock  ports.Clock
}

// MakeRoom refuses a directory that holds a workspace. Beside a marker it first settles
// what the marker is about; confirm is asked before an unfinished workspace is removed.
func (uc Create) MakeRoom(ctx context.Context, confirm func(context.Context) (bool, error)) error {
	if uc.Files.Has(marker) {
		if err := uc.clearUnfinished(ctx, confirm); err != nil {
			return err
		}
	}
	if uc.Files.Has(sealed) || uc.Files.Has(settings) {
		return fmt.Errorf("%s already holds a workspace (%s or %s exists); init never replaces one", uc.Dir, sealed, settings)
	}
	return nil
}

func (uc Create) clearUnfinished(ctx context.Context, confirm func(context.Context) (bool, error)) error {
	if uc.Files.Has(sealed) {
		if err := uc.checkUnfinished(); err != nil {
			return err
		}
		ok, err := confirm(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("an interrupted init left an unfinished %s in %s; nothing was removed", sealed, uc.Dir)
		}
		// The answer may have taken minutes. What is removed is what is there now:
		// a workspace that another run finished, or put there, while the question
		// waited is looked at again and kept.
		if uc.Files.Has(sealed) {
			if err := uc.checkUnfinished(); err != nil {
				return err
			}
		}
	}
	if !uc.Files.Has(sealed) {
		// a marker with no file beside it is stale: only the marker goes
		uc.Files.Remove(marker)
		return nil
	}
	uc.Files.Remove(sealed, settings, marker)
	return nil
}

// checkUnfinished refuses everything but the first workspace of an interrupted run. The
// marker is evidence only if it names this file and the file is exactly what Init
// leaves: nothing else is removed, whatever the operator answers. A file with another
// policy than standard is a finished workspace, and its stale marker goes.
//
// spec: SPO-Xunlock-PRE-035
func (uc Create) checkUnfinished() error {
	id := uc.Files.Unfinished()
	if id == "" {
		return fmt.Errorf("%s exists beside %s but does not name that file: nothing was removed. If %s is not a workspace you want, delete %s by hand", marker, sealed, sealed, marker)
	}
	if uc.Sealed.Describe == nil {
		return errNoSlotTable
	}
	info, err := uc.Sealed.Describe(uc.File)
	switch {
	case err != nil:
		return fmt.Errorf("%s exists beside %s, and it cannot be read (%v): nothing was removed. Delete %s by hand if it is stale", sealed, marker, err, marker)
	case info.Policy != "standard":
		uc.Files.Remove(marker)
		return fmt.Errorf("%s is a complete workspace (policy %s); the stale marker %s was removed and nothing else was touched. init never replaces a workspace", sealed, info.Policy, marker)
	case hex.EncodeToString(info.ID) != id || !justMade(info):
		return fmt.Errorf("%s is not the unfinished workspace the marker %s names (another workspace id, or it holds records, more history or other slots than a new one): nothing was removed. Delete %s by hand if it is stale", sealed, marker, marker)
	}
	return nil
}

var errNoSlotTable = errors.New("this build cannot read the slot table")

// justMade reports a file that is as Init leaves it: no record, one row of history, and
// one passphrase and one recovery slot.
func justMade(info custodyport.WorkspaceInfo) bool {
	kinds := map[string]int{}
	for _, s := range info.Slots {
		kinds[s.Kind]++
	}
	return info.Records == 0 && info.AuditRows == 1 && len(info.Slots) == 2 && kinds["passphrase"] == 1 && kinds["recovery"] == 1
}

// NewWorkspace is what the operator chose, and how the operator is told and given the
// recovery key.
type NewWorkspace struct {
	Settings   func() error // writes the settings file
	Passphrase *ports.Secret
	// Policy is standard, or the one to rotate to with the factors Daily and Recovery.
	Policy          string
	Daily, Recovery custodyport.FactorOpen
	// Tell is told once how it went, before the recovery key is delivered: made, or
	// not known.
	Tell func(made bool)
	// Deliver gives the operator the recovery key, which stays the use case's. When
	// uncertain it is valid only if the policy took effect.
	Deliver func(ctx context.Context, key *ports.Secret, uncertain bool) error
	// KeyWasShown: Deliver shows the key before it can fail, so a standard workspace
	// whose key was not confirmed is kept. One made under a policy is not.
	KeyWasShown bool
}

// UnsettledError: nobody knows whether the new workspace has its policy, and every file
// was kept.
type UnsettledError struct {
	Policy      string
	Undelivered error // why the recovery key did not reach the operator either
	Err         error
}

func (e *UnsettledError) Unwrap() error { return e.Err }
func (e *UnsettledError) Error() string {
	msg := fmt.Sprintf("the outcome of creating the workspace under policy %s is unknown, and the file was kept (with %s). Run `spo workspace policy show`: if it says %s, the workspace is complete and the key just shown is its recovery key; if it says standard, run init again and confirm the removal of the unfinished file", e.Policy, marker, e.Policy)
	if e.Undelivered != nil {
		msg += " (" + e.Undelivered.Error() + ")"
	}
	return msg
}

// Run makes the workspace, after MakeRoom. The passphrase stays the caller's.
func (uc Create) Run(ctx context.Context, n NewWorkspace) error {
	if err := uc.Files.MakeDir(); err != nil {
		return err
	}
	if err := n.Settings(); err != nil {
		return err
	}
	recovery, err := uc.Sealed.Init(uc.File, n.Passphrase)
	if err != nil {
		uc.Files.Remove(settings, marker)
		return err
	}
	defer recovery.Destroy()
	if n.Policy != "standard" {
		return uc.underPolicy(ctx, n, recovery)
	}
	n.Tell(true)
	err = n.Deliver(ctx, recovery, false)
	if err != nil && !n.KeyWasShown {
		// the key went nowhere, and nothing else opens the workspace when the
		// passphrase is lost
		uc.Files.Remove(sealed, settings)
		return undelivered(err)
	}
	return err
}

func undelivered(err error) error {
	return fmt.Errorf("%w. The workspace created by this run was removed because its recovery key was not delivered; run init again", err)
}

func (uc Create) underPolicy(ctx context.Context, n NewWorkspace, recovery *ports.Secret) error {
	// after Init and before the rotation: the marker names the file by its workspace id,
	// so it can only ever point at this one
	if err := uc.mark(n.Policy); err != nil {
		uc.Files.Remove(sealed, settings)
		return err
	}
	key, err := uc.rotate(ctx, n, recovery)
	if key != nil {
		defer key.Destroy()
	}
	if errors.Is(err, custodyport.ErrOutcomeUnknown) {
		// The commit may have happened; the file says, and its policy can be read
		// without a key.
		switch got, derr := uc.policy(); {
		case derr != nil:
			return uc.unsettled(ctx, n, key, err)
		case got != n.Policy:
			uc.Files.Remove(sealed, settings, marker)
			// not wrapped: the outcome is no longer an open question
			return fmt.Errorf("the rotation to %s did not take effect (its outcome was unknown, and the file is still %s); the workspace created by this run was removed: run init again", n.Policy, got)
		}
		err = nil
	}
	if err != nil {
		uc.Files.Remove(sealed, settings, marker)
		return fmt.Errorf("%w. The workspace created by this run was removed", err)
	}
	uc.Files.Remove(marker) // the rotation committed: the workspace is complete
	n.Tell(true)
	if key == nil {
		return nil
	}
	if err := n.Deliver(ctx, key, false); err != nil {
		uc.Files.Remove(sealed, settings, marker)
		return undelivered(err)
	}
	return nil
}

// unsettled keeps every file and hands over the key for the case that it is valid.
func (uc Create) unsettled(ctx context.Context, n NewWorkspace, key *ports.Secret, cause error) error {
	n.Tell(false)
	e := &UnsettledError{Policy: n.Policy, Err: cause}
	if key != nil {
		e.Undelivered = n.Deliver(ctx, key, true)
	}
	return e
}

func (uc Create) mark(policy string) error {
	if uc.Sealed.Describe == nil {
		return errors.New("this build cannot read the workspace id")
	}
	info, err := uc.Sealed.Describe(uc.File)
	if err != nil {
		return err
	}
	return uc.Files.Mark(custodyport.Unfinished{ID: hex.EncodeToString(info.ID), Policy: policy, Started: uc.Clock.Now()})
}

// policy is what the file has now.
func (uc Create) policy() (string, error) {
	info, err := uc.Sealed.Describe(uc.File)
	return info.Policy, err
}

// rotate gives the first workspace its policy, by the rotation every change of a policy
// is, and returns the new recovery key (nil under strict).
func (uc Create) rotate(ctx context.Context, n NewWorkspace, recovery *ports.Secret) (*ports.Secret, error) {
	st, err := uc.Sealed.Open(uc.File, n.Passphrase, custodyport.OpenOptions{})
	if err != nil {
		return nil, err
	}
	defer st.Close()
	key, _, err := Rotate{Store: st}.Run(ctx, custodyport.RotateRequest{Policy: n.Policy, Daily: n.Daily, Recovery: n.Recovery,
		CurrentRecovery: custodyport.FactorOpen{Recovery: copyOf(recovery)}})
	return key, err
}

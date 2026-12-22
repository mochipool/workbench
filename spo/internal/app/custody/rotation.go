package custody

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// Rotation is what the operator chose for a rotation, and the workspace as it is. The
// devices are paths; "" is one that was not named.
type Rotation struct {
	Now    custodyport.WorkspaceInfo
	Policy string // of the new table
	// RecoverySession: the workspace is opened with its recovery composite, so
	// SessionDevice is the current recovery authenticator and no daily one.
	RecoverySession bool
	SessionDevice   string
	NewDaily        string
	NewRecovery     string
	CurrentRecovery string
	YesStrict       bool
	YesRemove       []string // slot ids in hex
}

// RotationPlan is which authenticator does what in a rotation.
type RotationPlan struct {
	Daily string
	// DailyIsNew: Daily is another device than the session's, with a PIN of its own.
	DailyIsNew      bool
	CurrentRecovery string
	// SessionIsRecovery: the device that opened the session is the one that proves the
	// recovery path; its PIN was asked for already.
	SessionIsRecovery bool
	// Removes are the slots that the operator is warned about, also beside a refusal:
	// then the last one is the slot that was not confirmed.
	Removes []custodyport.Slot
}

// NeedsAuthenticator reports a rotation that presents or enrols one.
func NeedsAuthenticator(from, to string) bool { return to != "standard" || from == "hardware" }

// Plan refuses a rotation that cannot be made or that would weaken the workspace, before
// anything is asked for. The store refuses what the policy forbids too.
//
// spec: SPO-Xunlock-PRE-806
func (r Rotation) Plan() (p RotationPlan, err error) {
	from := r.Now.Policy
	if from == "strict" && r.Policy != "strict" {
		return p, errors.New("a strict workspace has no recovery credential to authorise a weaker policy, and this tool does not loosen it: nothing was asked")
	}
	p.Daily = r.NewDaily
	if p.Daily == "" && !r.RecoverySession {
		p.Daily = r.SessionDevice
	}
	p.DailyIsNew = p.Daily != "" && (r.RecoverySession || p.Daily != r.SessionDevice)
	switch {
	case r.Policy != "standard" && r.RecoverySession && p.Daily == "":
		return p, errors.New("in a recovery-composite session --fido2-device is the CURRENT recovery authenticator; name the new daily authenticator with --new-fido2-device (a device path as fido2-token -L prints it): nothing was asked")
	case r.Policy == "hardware" && r.NewRecovery == "":
		return p, errors.New("hardware needs a second authenticator for the recovery composite: give --recovery-device (the device path of fido2-token -L), and --new-fido2-device (or --fido2-device) for the daily one")
	case r.Policy == "hardware" && r.NewRecovery == p.Daily:
		return p, errors.New("the recovery authenticator must be a different device from the daily authenticator (the check is by device path and credential only: use two physically separate tokens)")
	case r.Policy == "strict" && !r.YesStrict:
		return p, errors.New("strict has no recovery key: if the authenticator is lost the workspace is lost. Add --yes-strict to go on")
	}
	if from == "strict" {
		// One daily factor rewrites a strict table: every slot it replaces may be
		// another holder's authenticator, so each is named and confirmed.
		for _, s := range r.Now.Slots {
			p.Removes = append(p.Removes, s)
			id := fmt.Sprintf("%x", s.ID)
			if !slices.ContainsFunc(r.YesRemove, func(y string) bool { return strings.ToLower(y) == id }) {
				return p, fmt.Errorf("a strict rotation removes every existing slot; confirm each with --yes-remove %s (slot %s). Nothing was changed", id, s.Kind)
			}
		}
	}
	p.CurrentRecovery = r.CurrentRecovery
	if from != "hardware" {
		return p, nil
	}
	if r.RecoverySession {
		if p.CurrentRecovery != "" && p.CurrentRecovery != r.SessionDevice {
			return p, errors.New("in a recovery-composite session --fido2-device is the current recovery authenticator; --current-recovery-device must not name another")
		}
		p.CurrentRecovery, p.SessionIsRecovery = r.SessionDevice, true
	}
	if p.CurrentRecovery == "" {
		p.CurrentRecovery = r.NewRecovery
	}
	switch {
	case p.CurrentRecovery == "":
		return p, errors.New("this workspace is under hardware: give --current-recovery-device (or --recovery-device), the authenticator of its recovery composite")
	case !r.RecoverySession && p.CurrentRecovery == r.SessionDevice:
		return p, errors.New("the current recovery authenticator must be a different device from the daily authenticator")
	case r.Policy != "standard" && p.Daily == p.CurrentRecovery:
		return p, errors.New("the new daily authenticator is the device of the current recovery composite: the recovery authenticator is kept apart from the daily one; name another device with --new-fido2-device")
	}
	return p, nil
}

// Removal is the removal of one slot, named by the first characters of its id.
type Removal struct {
	Now                          custodyport.WorkspaceInfo
	Prefix                       string
	NewRecovery, CurrentRecovery string // devices; "" for one that was not named
}

// Plan finds the slot and the device that presents the current recovery composite. It
// refuses, before anything is asked, to remove the last slot that the policy needs. The
// store refuses it too.
//
// spec: SPO-Xunlock-OUT-024
func (r Removal) Plan() (slot custodyport.Slot, currentRecovery string, err error) {
	if slot, err = slotByPrefix(r.Now, r.Prefix); err != nil {
		return slot, "", err
	}
	if err := keepsAWayIn(r.Now, slot); err != nil {
		return slot, "", err
	}
	currentRecovery = r.CurrentRecovery
	if r.Now.Policy == "hardware" {
		if currentRecovery == "" {
			currentRecovery = r.NewRecovery
		}
		if currentRecovery == "" {
			return slot, "", errors.New("this workspace is under hardware: give --recovery-device, the authenticator of its recovery composite")
		}
	}
	return slot, currentRecovery, nil
}

// CheckBackendFactor refuses a passphrase beside a Vault or KMS key where the policy
// asks for hardware.
func CheckBackendFactor(policy string, passphrase bool) error {
	if policy != "standard" && passphrase {
		return fmt.Errorf("this workspace has the policy %s: a Vault or KMS factor there needs a FIDO2 factor beside it (--with fido2); a backend with a passphrase is not hardware: nothing was asked", policy)
	}
	return nil
}

// CheckRecoverable refuses the recovery by the recovery key alone where the policy has
// no slot that it opens.
func CheckRecoverable(policy string) error {
	switch policy {
	case "standard":
		return nil
	case "strict":
		return errors.New("this workspace is under the strict policy: it has no recovery path, so `store recover` does not apply (a lost authenticator loses the workspace)")
	}
	return fmt.Errorf("this workspace is under the %s policy: it has no passphrase to replace, so `store recover` does not apply. To recover after a lost daily authenticator, open a session with the recovery composite and rotate: spo --unlock recovery-composite --fido2-device RECOVERY-DEVICE workspace rotate --policy %s --new-fido2-device NEW-DAILY --recovery-device NEW-RECOVERY (docs/how-to/slots-policy-and-rotation.md)", policy, policy)
}

// slotByPrefix finds the one slot whose id starts with the hex text given.
func slotByPrefix(info custodyport.WorkspaceInfo, prefix string) (custodyport.Slot, error) {
	var found []custodyport.Slot
	for _, s := range info.Slots {
		if prefix != "" && strings.HasPrefix(fmt.Sprintf("%x", s.ID), strings.ToLower(prefix)) {
			found = append(found, s)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return custodyport.Slot{}, fmt.Errorf("no slot has an id starting with %q; see: spo workspace slot list", prefix)
	}
	return custodyport.Slot{}, fmt.Errorf("%d slots have an id starting with %q; give more of it", len(found), prefix)
}

// keepsAWayIn refuses to remove the last slot that the policy needs.
//
// spec: SPO-Xunlock-OUT-024
func keepsAWayIn(info custodyport.WorkspaceInfo, gone custodyport.Slot) error {
	class := func(s custodyport.Slot) string {
		if s.Kind == "passphrase" || s.Kind == "recovery" {
			return s.Kind
		}
		for _, f := range s.Factors {
			if f == "recovery" {
				return "recovery"
			}
		}
		return "daily"
	}
	c := class(gone)
	if info.Policy == "standard" && c == "daily" {
		return nil
	}
	for _, s := range info.Slots {
		if !bytes.Equal(s.ID, gone.ID) && class(s) == c {
			return nil
		}
	}
	switch c {
	case "passphrase":
		return errors.New("this is the last passphrase slot, and under standard a workspace keeps at least one passphrase slot and one recovery slot. To open it with authenticators only: spo workspace rotate --policy hardware. To change the passphrase: spo store passphrase change. Nothing was asked")
	case "recovery":
		return errors.New("this is the only way to recover the workspace, so it stays. For a new recovery key: spo store recovery-key new, or spo workspace rotate under hardware. Nothing was asked")
	}
	return errors.New("this is the last slot that opens the workspace day to day, so it stays. Add another authenticator first (spo workspace slot add-fido2 --new-fido2-device DEV), then remove this one with the other as --fido2-device. Nothing was asked")
}

package custody

import (
	"errors"
	"fmt"
	"slices"

	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// Choice decides whether a sealed file opens with factors or with its passphrase. This
// is the one place that does: the file's own slot table and the operator's --unlock say
// it, no key is needed, and what cannot work is refused before anything is asked.
type Choice struct {
	// Describe is SealedOps.Describe; nil where the build cannot read a slot table.
	Describe func(path string) (custodyport.WorkspaceInfo, error)
	Unlock   string // --unlock; "" leaves it to the file
	// HasFactors and HasBackend: the binary reaches a FIDO2 factor source, or a client
	// of a Vault or KMS.
	HasFactors, HasBackend bool
}

// ForFile chooses for a workspace, or a copy of one that is only read. A true beside an
// error means nothing.
func (c Choice) ForFile(path string) (factors bool, err error) {
	named := c.Unlock == "fido2" || c.Unlock == "recovery-composite" || c.Unlock == "backend"
	if !named && c.Unlock != "" && c.Unlock != "passphrase" {
		return false, fmt.Errorf("--unlock %q: use passphrase, fido2, backend or recovery-composite", c.Unlock)
	}
	if c.Describe == nil {
		if named {
			return false, fmt.Errorf("--unlock %s is not available in this build", c.Unlock)
		}
		return false, nil
	}
	info, err := c.Describe(path)
	if err != nil {
		return false, err
	}
	if c.Unlock == "backend" {
		return true, c.checkBackend(info)
	}
	hasPass := slices.ContainsFunc(info.Slots, func(s custodyport.Slot) bool { return s.Kind == "passphrase" })
	if c.Unlock == "passphrase" && !hasPass {
		return false, fmt.Errorf("this workspace has the policy %s and no passphrase slot: nothing opens from a passphrase alone; use --unlock fido2", info.Policy)
	}
	factors = named || c.Unlock == "" && !hasPass
	if factors && !c.HasFactors {
		return false, errors.New("this workspace unlocks through a FIDO2 authenticator, and this binary has no FIDO2 factor source (the libfido2 tools fido2-token, fido2-cred and fido2-assert must be in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
	}
	return factors, nil
}

func (c Choice) checkBackend(info custodyport.WorkspaceInfo) error {
	if !c.HasBackend {
		return errors.New("--unlock backend: this binary has no Vault or KMS client: nothing was asked")
	}
	for _, s := range info.Slots {
		if slices.Contains(s.Factors, "backend") {
			return nil
		}
	}
	return errors.New("--unlock backend: no slot of this workspace has a Vault or KMS factor (see: spo workspace slot list): nothing was asked")
}

// ErrBackupNeedsFactors refuses a backup that ForBackup says needs factors, where the
// binary cannot present them.
var ErrBackupNeedsFactors = errors.New("the backup is of a workspace that unlocks through FIDO2 factors, and this binary has no FIDO2 factor source (the libfido2 tools are not in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")

// ForBackup chooses for a backup that is to be restored, by its policy alone: --unlock is
// about the workspace, not about the backup.
func (c Choice) ForBackup(path string) (factors bool, err error) {
	if c.Describe == nil {
		return false, nil
	}
	info, err := c.Describe(path)
	if err != nil {
		return false, fmt.Errorf("the backup cannot be read as a workspace: %w", err)
	}
	return noPassphrase(info.Policy), nil
}

// noPassphrase reports a policy under which no passphrase alone opens the file.
func noPassphrase(policy string) bool { return policy == "hardware" || policy == "strict" }

// ForLayout chooses for a sealed layout, from the policy of the table the pin vouches for
// and that of the table the check will unlock. A hardware or strict table is never
// unlocked by a passphrase: both policies are looked at, so a table that is not the
// vouched one cannot lead to a passphrase prompt even if the check before this failed to
// refuse it. The recovery composite is never used.
func (c Choice) ForLayout(vouched, used string) (factors bool, err error) {
	factors = noPassphrase(vouched) || noPassphrase(used)
	switch {
	case c.Unlock != "" && c.Unlock != "passphrase" && c.Unlock != "fido2":
		return false, fmt.Errorf("--unlock %q: use passphrase or fido2", c.Unlock)
	case factors && c.Unlock == "passphrase":
		return false, fmt.Errorf("the layout's workspace has the policy %s: no passphrase opens it; use --unlock fido2 (nothing was asked)", vouched)
	case !factors && c.Unlock == "fido2":
		return false, fmt.Errorf("the layout's workspace has the policy %s: it is opened with its passphrase, not an authenticator (nothing was asked)", used)
	case factors && !c.HasFactors:
		return false, errors.New("this layout's workspace unlocks through a FIDO2 authenticator, and this binary has no FIDO2 factor source (the libfido2 tools fido2-token, fido2-cred and fido2-assert must be in the toolchain manifest that SPO_TOOLCHAIN names, see docs/how-to/install-spo.md): nothing was asked")
	}
	return factors, nil
}

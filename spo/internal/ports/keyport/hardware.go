package keyport

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
)

// Hardware wallet capabilities beyond the generic signer ports (ADR 0008).
// They exist because a device has needs a vault does not: the transaction
// body must be in the encoding the device accepts, a witness may carry
// declarations about the change outputs, and the device can be asked for a
// policy id. A use case that does not care types against the generic ports; a
// hardware signer implements these as well.

// ErrNoHardwareSigner means a key is held on a hardware wallet and no hardware
// signer is configured: the pinned cardano-hw-cli is missing from the release
// set or no session factory was wired. The message names what is missing.
var ErrNoHardwareSigner = errors.New("no hardware signer is configured: it needs the release set's cardano-hw-cli and a connected, unlocked device with the Cardano app open")

// HardwarePolicyIDer asks the device for the id of a native policy script
// (SPO-10-EXT-005): the device shows the script's expiry slot. The script is
// the cardano-cli native script JSON.
type HardwarePolicyIDer interface {
	Signer
	PolicyID(ctx context.Context, key custody.Key[custody.Policy], script []byte) (string, error)
}

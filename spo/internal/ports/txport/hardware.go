package txport

import (
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
)

// HardwareCanonicalizer brings a transaction body to the form a hardware
// wallet accepts (CIP-21 canonical ordering and definite lengths; spec:
// SPO-Ctx-EXT-001, SPO-Ptx-EXT-005). The new body has a different id, so a use
// case calls Canonicalize BEFORE the body is fixed, shown to the operator or
// put in a collection (SPO-Xparty-INV-012), and signs only the result: a
// TxWitnesser witnesses the body it is given and refuses one that is not
// canonical.
type HardwareCanonicalizer interface {
	keyport.Signer
	// Canonicalize returns the body in hardware form and whether it changed.
	// The id is recomputed for a changed body. The Unrestricted option of
	// SPO-Ctx-IF-001 is the caller's explicit choice.
	Canonicalize(ctx context.Context, body txbuild.TxBody, opt HardwareTxOptions) (txbuild.TxBody, bool, error)
}

// HardwareTxOptions are what a device needs to know about one transaction.
type HardwareTxOptions struct {
	// Unrestricted allows `--allow-unrestricted-mode` (SPO-21b-PR-001): the
	// device signs a transaction with a certificate or vote it does not own.
	// Never implied; a use case sets it only after the operator agreed, and
	// puts custody.FeatUnrestricted in the Demand.
	Unrestricted bool
	// ChangeKeys are keys whose hardware signing files are declared as
	// `--change-output-key-file`, so the device recognises the change output
	// (SPO-Ptx-INV-009, SPO-01sendLovelaces-EXT-002).
	ChangeKeys []custody.KeyRef
	// ForPeer says that a peer asked over a session. The device then signs with no
	// key that a peer cannot ask for: a pool's cold key or a DRep key that the body
	// names is not put into the call (SPO-Xparty-SEC-863).
	ForPeer bool
}

// HardwareWitnesser is a TxWitnesser that takes the options of a device.
// Witness is WitnessWith with no options.
type HardwareWitnesser interface {
	TxWitnesser
	WitnessWith(ctx context.Context, key custody.KeyRef, body txbuild.TxBody, opt HardwareTxOptions) (txbuild.Witness, error)
}

// ErrNotHardwareCanonical is returned by a hardware witness for a body that
// is not in hardware form. Canonical holds the bytes the tool proposes (the
// body's CBOR), so the caller can show what would change; the caller's way out
// is HardwareCanonicalizer.Canonicalize before the body is fixed, never to
// sign the changed body in place.
type ErrNotHardwareCanonical struct{ Canonical []byte }

func (e *ErrNotHardwareCanonical) Error() string {
	return "the transaction body is not in the canonical form a hardware wallet accepts (it would change under `cardano-hw-cli transaction transform`); canonicalise the body before it is fixed and shown"
}

// HardwareMultiWitnesser witnesses one body with several hardware keys in ONE
// device call (`transaction witness` with several `--hw-signing-file`
// arguments), as the combined node and payment witness of 05c does
// (SPO-05c-EXT-004). The witnesses come back in the order of the keys. A device
// signs a certificate, a withdrawal or a vote only when it is shown the key they
// name, so a use case hands over all the keys of a body at once
// (SPO-Xcustody-INV-760). Not confirmed on a device: checklist item 19.
type HardwareMultiWitnesser interface {
	HardwareWitnesser
	WitnessMany(ctx context.Context, keys []custody.KeyRef, body txbuild.TxBody, opt HardwareTxOptions) ([]txbuild.Witness, error)
}

// IsHardware reports whether a connected signer is a hardware wallet. It asks
// for the capability (the signer takes the options of a device witness), not
// for where the signer sits: no use case branches on a holder.
func IsHardware(s keyport.Signer) bool {
	_, ok := s.(HardwareWitnesser)
	return ok
}

// OnDevice reports whether the signer the directory connects for the key is a
// hardware wallet; no connected signer is "no". It asks the directory, as a
// signer does, so the answer is the one the plan will see.
func OnDevice(dir keyport.SignerDirectory, k custody.KeyRef) bool {
	if dir == nil {
		return false
	}
	s, err := dir.SignerFor(k)
	if err != nil {
		// The directory knows the key is held on a device but none is connected.
		return errors.Is(err, keyport.ErrNoHardwareSigner)
	}
	return IsHardware(s)
}

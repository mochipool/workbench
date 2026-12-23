package signatureport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
)

// Cip36HardwareOptions are what a device needs to know about one Catalyst
// registration.
type Cip36HardwareOptions struct {
	// RewardsKey is the payment key whose hardware signing file is passed as
	// `--payment-address-signing-key-hwsfile` (SPO-09a-INV-004): the rewards
	// go to the same device, which avoids the device's "unusual request"
	// warning. Nil passes none. The adapter checks that the key is the
	// payment credential of the rewards address.
	RewardsKey *custody.KeyRef
}

// HardwareCip36Signer is a Cip36Signer that takes the options of a device.
// SignCip36 is SignCip36With with none.
type HardwareCip36Signer interface {
	Cip36Signer
	SignCip36With(ctx context.Context, key custody.Key[custody.Stake], reg cose.Cip36, opt Cip36HardwareOptions) (Registration, error)
}

package assetport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// PolicyIDCalculator gives the policy id of a native script: the blake2b-224
// hash of the script's CBOR with the native-script tag (what
// `cardano-cli transaction policyid` prints). The script is the JSON of a
// `.policy.script` file.
type PolicyIDCalculator interface {
	PolicyID(scriptJSON []byte) ([28]byte, error)
}

// ConfirmedUpdateHook is told, by the command that runs `offline execute`, that
// a transaction whose queue entry carried an update (the `spoAssetPending`
// field) is confirmed in a block. update is that field's JSON. The hook
// applies the update when this workspace holds the pending record or the
// record the update names, and does nothing otherwise: the online machine
// usually holds neither. Confirmation also travels back to the offline machine
// in the history of the transfer file (assets.SettleFromBundle).
type ConfirmedUpdateHook interface {
	OnConfirmedUpdate(ctx context.Context, txid chain.TxID, update string) error
}

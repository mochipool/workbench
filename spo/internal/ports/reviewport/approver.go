package reviewport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// SigningApprover shows a signer what a body does and asks for approval
// before a witness is made. Upstream's 05d `sign` shows the id, the dates,
// the type and the ticker, not the transaction, and asks nothing
// (SPO-05d-INV-008, SPO-05d-SEC-002); the port shows the decoded body and a
// witness is made only on a yes.
type SigningApprover interface {
	ApproveSigning(ctx context.Context, ask SigningAsk) (bool, error)
}

// SigningAsk is what a signer decides on: the decoded body (certificates,
// deposits, outputs, fee, TTL, required signers), and the slot it would sign with
// the key it would use.
type SigningAsk struct {
	Slot string
	Role custody.Role
	Key  [28]byte
	View txview.TxView
	// Aux is the metadata beside the body, nil when there is none.
	Aux *txview.AuxView
	// Scripts are the native scripts (CBOR) the transaction carries.
	Scripts [][]byte
	// Parts explain the body: the scripts again, the governance actions decoded, and
	// the Plutus part of a guardrails check.
	Parts pool.FileParts
}

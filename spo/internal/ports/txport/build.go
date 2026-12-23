package txport

import (
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// MinOutputCalculator gives the minimum lovelace of an output under the
// protocol parameters (SPO-Ptx-EXT-003).
type MinOutputCalculator interface {
	MinOutput(p chain.ProtocolParameters, out txbuild.Output) (chain.Lovelace, error)
}

// FeeEstimator gives the minimum fee and the size of a body once the
// workflow's fixed number of vkey witnesses is added (SPO-Ptx-EXT-002,
// SPO-Ptx-INV-006).
type FeeEstimator interface {
	EstimateFee(p chain.ProtocolParameters, body txbuild.TxBody, witnesses uint) (chain.Lovelace, error)
	EstimateSize(body txbuild.TxBody, witnesses uint) (int, error)
}

// TxBodyBuilder builds the body of a spec (SPO-Ptx-EXT-001, EXT-004). The
// same spec always gives the same bytes.
type TxBodyBuilder interface {
	BuildBody(spec txbuild.BodySpec) (txbuild.TxBody, error)
}

// TxAssembler puts witnesses into a body and gives the signed transaction.
type TxAssembler interface {
	Assemble(body txbuild.TxBody, witnesses []txbuild.Witness) (txbuild.SignedTx, error)
}

package txflow

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// RouteCollect is the route of a transaction whose signatures are collected.
const RouteCollect = "collect"

// ErrNotCollectable: a key that is not here has no way to sign elsewhere.
var ErrNotCollectable = errors.New("this key cannot sign on another computer")

// Collecting is a confirmed transaction, ready to be signed by several holders.
type Collecting struct {
	Body txbuild.TxBody
	TTL  uint64
	// Slots are all the signatures in order; Local signs those held here.
	Slots []Slot
	// Needed, when set, is how many of the slots are enough (PrepareOptions.Needed).
	Needed   uint
	Local    Prepared
	Summary  txport.TxSummary
	Queued   txport.QueuedTx
	Consumes []ports.NamedRef
}

// Collector opens the witness collection of a confirmed transaction.
type Collector func(ctx context.Context, c Collecting) error

func collectSlots(in []Slot) []Slot {
	out := append([]Slot(nil), in...)
	for i := range out {
		if out[i].Name != "" {
			out[i].Label = out[i].Name
		}
	}
	return out
}

// collectOptions leaves what cannot be signed here to its holder. Whether one of
// them has a device is not known, so the body is canonical whenever it can be.
func collectOptions(opt PrepareOptions) PrepareOptions {
	opt.AllowPending, opt.DeviceElsewhere = true, true
	return opt
}

func checkCollectable(pending []Slot) error {
	for _, s := range pending {
		if !s.Key.Role.SignsElsewhere() {
			return fmt.Errorf("%w: the %s key of %s", ErrNotCollectable, s.Key.Role, s.Label)
		}
	}
	return nil
}

// OpenCollection hands a body that was built and confirmed to the collector, for a
// workflow that runs Build and Confirm itself. The Pipeline has a Collector.
func (p Pipeline) OpenCollection(ctx context.Context, in Input, b Built, skipped bool) (Result, error) {
	return p.collect(ctx, in, b, skipped)
}

// collect hands the confirmed body to the collector. The pending record of the
// workflow (Stage) is kept from now on, under the id that every signature is for:
// settling drops it when the transaction is never sent.
//
// spec: SPO-Xparty-PRE-301
func (p Pipeline) collect(ctx context.Context, in Input, b Built, skipped bool) (Result, error) {
	spec, body := b.Balanced.Spec, b.Balanced.Body
	if in.Stage != nil {
		extra, err := in.Stage(ctx, body.ID, spec.TTL, p.Queue != nil)
		if err != nil {
			return Result{}, err
		}
		in.Queued.Extra = append(append([]txport.QueuedField(nil), in.Queued.Extra...), extra...)
	}
	if err := p.Collect(ctx, Collecting{Body: body, TTL: spec.TTL, Slots: in.Prepared.all, Needed: in.Prepared.needed, Local: in.Prepared, Summary: in.Summary, Queued: in.Queued, Consumes: in.Consumes}); err != nil {
		return Result{}, err
	}
	return Result{TxID: body.ID, Fee: spec.Fee, TTL: spec.TTL, Outputs: spec.Outputs, Inputs: len(spec.Inputs), Size: b.EstimatedSize, Collecting: true, ApprovalSkipped: skipped}, nil
}

package cli

import (
	"context"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// arrived is what an entry of the inbox says of itself. A signing request that no
// longer waits (answered, withdrawn, out of time) does not go on saying that
// nothing is signed until it is approved.
//
// spec: SPO-Xmail-OUT-888
func arrived(e mail.Entry, waiting map[party.MessageID]bool) string {
	if e.Type == party.TypeSigningRequest && waiting != nil && !waiting[e.ID] {
		return "asked for your signature: it does not wait for you any more"
	}
	return safePlain(e.Detail)
}

// waitingRequests are the signing requests that still wait, nil when they cannot
// be read.
func (r *partyRun) waitingRequests(ctx context.Context) map[party.MessageID]bool {
	reqs, err := multisig.Signer{Node: r.node()}.Pending(ctx)
	if err != nil {
		return nil
	}
	out := map[party.MessageID]bool{}
	for _, q := range reqs {
		out[q.ID] = true
	}
	return out
}

// finishSteps are, for each party whose signature is in a collection that now
// lacks none, the command that finishes it, so that the inbox entry of a
// returned signature says what is left to do. It reads and changes nothing. A
// workspace whose names cannot be listed gives none.
//
// spec: SPO-Xmail-OUT-880
func (r *partyRun) finishSteps(ctx context.Context) map[party.Fingerprint]string {
	lister, ok := r.s.Store.(ports.SourceLister)
	if !ok {
		return nil
	}
	listing, err := lister.List(ctx)
	if err != nil {
		return nil
	}
	out := map[party.Fingerprint]string{}
	_ = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		for _, e := range listing.Entries {
			if e.Ref.Kind != ports.PoolDescriptor && e.Ref.Kind != ports.MultisigCollection {
				continue
			}
			raw, err := rd.Get(e.Ref)
			if err != nil {
				continue
			}
			d, err := pool.ParseDescriptor(raw)
			if err != nil {
				continue
			}
			c, err := d.Collection(r.env.TxIDs.TransactionID)
			if err != nil || c == nil || c.State(0) != pool.CollectionOpenComplete {
				continue
			}
			step := fmt.Sprintf("no signature is missing: finish it with spo pool register %s %s", safePlain(e.Ref.Name), safePlain(c.PayName))
			if e.Ref.Kind == ports.MultisigCollection {
				step = "no signature is missing: send it with spo tx witness send " + safePlain(e.Ref.Name)
			}
			for _, s := range c.Slots {
				if s.Filled() && s.Assigned() {
					out[s.PartyFingerprint] = step
				}
			}
		}
		return nil
	})
	return out
}

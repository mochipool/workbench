package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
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

// waitsToFinish says whether a collection lacks no signature and can still be
// sent: end is when its transaction stops being valid, zero when this mode
// cannot tell.
//
// spec: SPO-Xmail-OUT-889
func waitsToFinish(c signing.Session, end, now time.Time) bool {
	return c.State(0) == signing.OpenComplete && (end.IsZero() || now.Before(end))
}

// sendBack says to whom a signed witness file goes back.
//
// spec: SPO-Xparty-OUT-889
func sendBack(v txview.TxView) string {
	for _, c := range v.Certificates {
		if c.Kind == txview.CertPoolRegistration {
			return "Send it back to the pool operator."
		}
	}
	return "Send it back to whoever sent you the file."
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
	coord := multisig.Coordinator{Node: r.node(), TxIDs: r.env.TxIDs}
	for _, e := range listing.Entries {
		var c *signing.Session
		step := ""
		switch e.Ref.Kind {
		case ports.MultisigCollection:
			info, err := coord.Standalone(ctx, e.Ref.Name)
			if err != nil {
				continue
			}
			c, step = &info.Coll, "no signature is missing: send it with spo tx witness send "+safePlain(e.Ref.Name)
		case ports.PoolDescriptor:
			if err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
				raw, err := rd.Get(e.Ref)
				if err != nil {
					return err
				}
				d, err := pool.ParseDescriptor(raw)
				if err != nil {
					return err
				}
				c, err = d.Collection(r.env.TxIDs.TransactionID)
				return err
			}); err != nil || c == nil {
				continue
			}
			step = fmt.Sprintf("no signature is missing: finish it with spo pool register %s %s", safePlain(e.Ref.Name), safePlain(c.PayName))
		default:
			continue
		}
		if !waitsToFinish(*c, r.env.slotTime(ctx, c.TTL), r.env.Clock.Now()) {
			continue
		}
		for _, s := range c.Slots {
			if s.Filled() && s.Assigned() {
				out[s.PartyFingerprint] = step
			}
		}
	}
	return out
}

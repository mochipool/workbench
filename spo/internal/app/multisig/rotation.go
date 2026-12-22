package multisig

import (
	"context"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/idrotation"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// The rotation of an identity is app/idrotation's; these are its names for a Node, and
// what a rotation does to the collections and the requests.
type (
	// PendingRotation is idrotation.PendingRotation.
	PendingRotation = idrotation.PendingRotation
	// RotationAccepted is idrotation.RotationAccepted.
	RotationAccepted = idrotation.RotationAccepted
	// RotationDone is idrotation.RotationDone.
	RotationDone = idrotation.RotationDone
)

// The errors of a rotation.
var (
	ErrNoRotation              = idrotation.ErrNoRotation
	ErrRotationQueueFull       = idrotation.ErrRotationQueueFull
	ErrRotationIdentityChanged = idrotation.ErrRotationIdentityChanged
	ErrRotationUndelivered     = idrotation.ErrRotationUndelivered
	ErrOldKeyUnavailable       = idrotation.ErrOldKeyUnavailable
)

// RotationAnnouncementLifetime is idrotation.RotationAnnouncementLifetime.
const RotationAnnouncementLifetime = idrotation.RotationAnnouncementLifetime

// ClosedRotated is the outcome a request is closed with, besides the collection's: the
// identity of its sender or of this machine was rotated (SPO-Xparty-INV-033).
const ClosedRotated = "rotated"

func (n Node) rotation() idrotation.Service {
	return idrotation.Service{Intake: n.intake(), Registry: n.Parties, Signings: rotatedRecords{n}, Link: n.Link}
}

// PendingRotations is idrotation.Service.PendingRotations.
func (n Node) PendingRotations(ctx context.Context) ([]PendingRotation, error) {
	return n.rotation().PendingRotations(ctx)
}

// RotationOf is idrotation.Service.RotationOf.
func (n Node) RotationOf(ctx context.Context, name string) (PendingRotation, error) {
	return n.rotation().RotationOf(ctx, name)
}

// AcceptRotation is idrotation.Service.AcceptRotation.
func (n Node) AcceptRotation(ctx context.Context, name string, a party.RotationAcceptance, hooks ...func(w ports.NamedWriter, retired, next party.Party) error) (RotationAccepted, error) {
	return n.rotation().AcceptRotation(ctx, name, a, hooks...)
}

// RejectRotation is idrotation.Service.RejectRotation.
func (n Node) RejectRotation(ctx context.Context, name string) error {
	return n.rotation().RejectRotation(ctx, name)
}

// RotateIdentity is idrotation.Service.RotateIdentity.
func (n Node) RotateIdentity(ctx context.Context, label string, hooks ...func(w ports.NamedWriter, old, next party.Fingerprint) error) (RotationDone, error) {
	return n.rotation().RotateIdentity(ctx, label, hooks...)
}

// RotateDelivering is idrotation.Service.RotateDelivering.
func (n Node) RotateDelivering(ctx context.Context, label string, deliver func(context.Context, []partyport.SealedAnnouncement) map[party.MessageID]bool,
	hooks ...func(w ports.NamedWriter, old, next party.Fingerprint) error) (RotationDone, error) {
	return n.rotation().RotateDelivering(ctx, label, deliver, hooks...)
}

// RotateWith is idrotation.Service.RotateWith.
func (n Node) RotateWith(ctx context.Context, req partyport.RotateRequest, deliver func(context.Context, []partyport.SealedAnnouncement) map[party.MessageID]bool,
	hooks ...func(w ports.NamedWriter, old, next party.Fingerprint) error) (RotationDone, error) {
	return n.rotation().RotateWith(ctx, req, deliver, hooks...)
}

// rotatedRecords is idrotation.Signings over the records of the coordinator and the signer.
type rotatedRecords struct{ n Node }

// Announced are the rotations in the signer's record.
func (s rotatedRecords) Announced(r ports.NamedReader) ([]idrotation.Announced, error) {
	st, err := readSigner(r)
	return st.Rotations, err
}

// SaveAnnounced replaces them.
func (s rotatedRecords) SaveAnnounced(w ports.NamedWriter, all []idrotation.Announced) error {
	st, err := readSigner(w)
	if err != nil {
		return err
	}
	st.Rotations = all
	return writeJSON(w, signerRef, st)
}

// DropTo is Node.dropTo.
func (s rotatedRecords) DropTo(w ports.NamedWriter, to party.Fingerprint) (int, error) {
	return s.n.dropTo(w, to)
}

// CloseRequests marks the requests that wait for a decision, of a sender or, for nil, of
// all, as closed because an identity was rotated.
func (s rotatedRecords) CloseRequests(w ports.NamedWriter, from *party.Fingerprint) (int, error) {
	st, err := readSigner(w)
	if err != nil {
		return 0, err
	}
	closed := 0
	for i := range st.Requests {
		q := &st.Requests[i]
		if (from == nil || q.From == hexFP(*from)) && q.Closed == "" && (q.State == reqPending || q.State == reqSigning) {
			q.Closed = ClosedRotated
			closed++
		}
	}
	return closed, writeJSON(w, signerRef, st)
}

// VoidSlots removes, from every open collection, the request that was sealed to the
// party with that fingerprint, so a response to it is refused (SPO-Xparty-PRE-005) and
// a new request goes to the new identity (SPO-Xparty-INV-033). For nil it
// removes every outstanding request: this machine's old identity sealed them.
func (s rotatedRecords) VoidSlots(w ports.NamedWriter, to *party.Fingerprint, now time.Time) (int, error) {
	st, err := readCoord(w)
	if err != nil {
		return 0, err
	}
	why := "this machine's identity was rotated: request it again"
	hit := func(ss slotState) bool { return ss.To != "" || ss.LastRequest != "" }
	if to != nil {
		why = "the party's identity was rotated: request it again"
		hit = func(ss slotState) bool { return ss.To == hexFP(*to) }
	}
	voided := 0
	for i := range st.Collections {
		cs := &st.Collections[i]
		if cs.Closed != "" {
			continue
		}
		for slot, ss := range cs.Slots {
			if !hit(ss) {
				continue
			}
			cs.Slots[slot] = slotState{}
			voided++
			ev := eventOf(now, "request-voided", cs.ID, slot, [32]byte{})
			ev.Detail = why
			if err := appendEvent(w, ev); err != nil {
				return voided, err
			}
		}
	}
	if voided == 0 {
		return 0, nil
	}
	return voided, writeJSON(w, coordRef, st)
}

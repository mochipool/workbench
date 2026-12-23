package parties

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partylog"
)

// The audit log is domain/party's (party.EventLog) and its record ports/partylog's.
// These are its names here, for the commands that show it.

// Event is party.Event.
type Event = party.Event

// The bounds of the log.
const (
	MaxSecurityEvents          = party.MaxSecurityEvents
	MaxNoiseEvents             = party.MaxNoiseEvents
	MaxPeerEvents              = party.MaxPeerEvents
	MaxEventsPerSender         = party.MaxEventsPerSender
	MaxRoutineEventsPerSender  = party.MaxRoutineEventsPerSender
	MaxRefusalEntriesPerSender = party.MaxRefusalEntriesPerSender
	OtherRefusals              = party.OtherRefusals
)

// PeerKinds lists the kinds of event that count to a peer's share.
func PeerKinds() []string { return party.PeerKinds() }

// Events reads the security log, oldest first.
func Events(r ports.NamedReader) ([]Event, error) { return partylog.Events(r) }

// Noise reads the ring of unauthenticated refusals, and how many there have been.
func Noise(r ports.NamedReader) (ring []Event, total uint64, err error) { return partylog.Noise(r) }

// AppendEvent adds a security event inside the caller's transaction.
func AppendEvent(w ports.NamedWriter, e Event) error { return partylog.Append(w, e) }

// AppendRefusal adds a refusal of an authenticated sender, coalesced.
func AppendRefusal(w ports.NamedWriter, e Event) error { return partylog.AppendRefusal(w, e) }

// AppendNoise records an unauthenticated refusal.
func AppendNoise(w ports.NamedWriter, e Event) error { return partylog.AppendNoise(w, e) }

// NoteDecline writes the operator's own reason for declining a request to the
// security events. The reason is never sent. The refusal is already committed
// when this runs, so a failure is returned for the operator to know that the log
// lacks the reason.
type NoteDecline struct {
	Store ports.NamedStore
	Clock ports.Clock
}

// Run records the note.
//
// spec: SPO-Xparty-INV-401
func (uc NoteDecline) Run(ctx context.Context, coordinator party.Fingerprint, reason string) error {
	return uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		return AppendEvent(w, Event{At: uc.Clock.Now(), Kind: "request-decline-note", Peer: coordinator.String(), Detail: reason})
	})
}

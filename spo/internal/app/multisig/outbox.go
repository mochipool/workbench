package multisig

import (
	"fmt"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/holding"
	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The outbox is an aggregate of the Mail context (domain/mail.Outbox, use cases in
// app/mail). A request, an answer or a notice enters it in the transaction that made
// it, so the collections and the requests reach it through Node.Outbox with the
// writer they have. These are its names here, for the commands that show it.
type (
	// OutItem is mail.OutItem: a copy, which changes nothing in the outbox.
	OutItem = mail.OutItem
	// OutRefusal is mail.OutRefusal.
	OutRefusal = mail.OutRefusal
	// ItemHolder is mail.ItemHolder.
	ItemHolder = mail.ItemHolder
	// Outbox is app/mail's Outbox.
	Outbox = appmail.Outbox
	// Pump, Handler and Handled are app/mail's.
	Pump    = appmail.Pump
	Handler = appmail.Handler
	Handled = appmail.Handled
)

// RefusedRetryAfter is mail.RefusedRetryAfter.
const RefusedRetryAfter = mail.RefusedRetryAfter

// The errors of the outbox.
var (
	ErrOutboxNotWired   = appmail.ErrOutboxNotWired
	ErrNotDue           = mail.ErrNotDue
	ErrIdentityChanged  = mail.ErrIdentityChanged
	ErrKeepNotice       = mail.ErrKeepNotice
	ErrKeepRotation     = mail.ErrKeepRotation
	ErrKeepHousekeeping = mail.ErrKeepHousekeeping
	ErrAnswerLeft       = mail.ErrAnswerLeft
)

// Outbox is the outbox of this node.
func (n Node) Outbox() Outbox {
	return Outbox{Store: n.Store, Boxes: n.Boxes, Clock: n.Clock, Offline: n.Offline, Parties: n.Parties, Kit: n.Kit, Audited: auditSubject}
}

// enqueue is Outbox.Queue.
func (n Node) enqueue(w ports.NamedWriter, now time.Time, sealer party.Fingerprint, add ...OutItem) error {
	return n.Outbox().Queue(w, now, sealer, add...)
}

// enqueueRotation is Outbox.Announce. Only RotateWith calls it.
func (n Node) enqueueRotation(w ports.NamedWriter, now time.Time, old party.Fingerprint, acked func(id string) bool, add ...OutItem) error {
	if err := n.Outbox().Announce(w, now, old, acked, add...); err != nil {
		return fmt.Errorf("enqueueRotation: %w", err)
	}
	return nil
}

// settle changes the outbox in the caller's transaction by something that always
// writes it.
func (n Node) settle(w ports.NamedWriter, f func(*mail.Outbox)) error {
	return n.Outbox().Change(w, func(b *mail.Outbox) (bool, error) { f(b); return true, nil })
}

// localFingerprint is the fingerprint of the identity this workspace holds now.
func (n Node) localFingerprint(r ports.NamedReader) (party.Fingerprint, error) {
	return n.Outbox().Identity(r)
}

// dropTo removes the undelivered envelopes addressed to a party, inside the
// caller's transaction (revocation), and what this device and the party did as
// holders for others or for each other.
func (n Node) dropTo(w ports.NamedWriter, to party.Fingerprint) (dropped int, err error) {
	if err := holding.DropParty(w, to); err != nil {
		return 0, err
	}
	err = n.Outbox().Change(w, func(b *mail.Outbox) (changed bool, _ error) {
		dropped, changed = b.Forsake(to)
		return changed, nil
	})
	return dropped, err
}

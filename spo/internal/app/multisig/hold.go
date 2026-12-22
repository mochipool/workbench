package multisig

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/app/holding"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// The holder peers are app/holding's; these are its names for a Node.
type (
	// HoldRequest is holding.Request.
	HoldRequest = holding.Request
	// HoldPairs is holding.Pairs.
	HoldPairs = holding.Pairs
	// HoldAllowed is holding.Allowed.
	HoldAllowed = holding.Allowed
	// HoldOffered is holding.Offered.
	HoldOffered = holding.Offered
	// HoldsView is holding.View.
	HoldsView = holding.View
	// HoldJob is mail.HoldJob.
	HoldJob = mail.HoldJob
)

// ErrHoldByFile is holding.ErrHoldByFile.
var ErrHoldByFile = holding.ErrHoldByFile

func (n Node) holding() holding.Service {
	return holding.Service{Intake: n.intake(), Unpadded: n.HoldUnpadded}
}

// GrantHold is holding.Service.GrantHold.
func (n Node) GrantHold(ctx context.Context, qs ...HoldRequest) error {
	return n.holding().GrantHold(ctx, qs...)
}

// EndHold is holding.Service.EndHold.
func (n Node) EndHold(ctx context.Context, qs ...HoldRequest) error {
	return n.holding().EndHold(ctx, qs...)
}

// PairsFor is holding.Service.PairsFor.
func (n Node) PairsFor(ctx context.Context, holder string) (HoldPairs, error) {
	return n.holding().PairsFor(ctx, holder)
}

// KeepHolds is holding.Service.KeepHolds.
func (n Node) KeepHolds(ctx context.Context) error { return n.holding().KeepHolds(ctx) }

// Holds is holding.Service.Holds.
func (n Node) Holds(ctx context.Context) (HoldsView, error) { return n.holding().Holds(ctx) }

// HoldJobs is holding.Service.HoldJobs.
func (n Node) HoldJobs(ctx context.Context, online, away func(party.Fingerprint) bool) ([]HoldJob, error) {
	return n.holding().HoldJobs(ctx, online, away)
}

// DoHold is holding.Service.DoHold.
func (n Node) DoHold(ctx context.Context, j HoldJob, send func(ctx context.Context, to party.Fingerprint, envelope []byte) error) error {
	return n.holding().DoHold(ctx, j, send)
}

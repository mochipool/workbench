package multisig

import (
	"context"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/freshproof"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
)

// The wallet proofs are app/freshproof's; these are its names for a Node.
type (
	// ProofKit is freshproof.ProofKit.
	ProofKit = freshproof.ProofKit
	// ProofRequest is freshproof.ProofRequest.
	ProofRequest = freshproof.ProofRequest
	// PeerProof is freshproof.PeerProof.
	PeerProof = freshproof.PeerProof
	// Renewal is freshproof.Renewal.
	Renewal = freshproof.Renewal
	// ProofOffer is freshproof.ProofOffer.
	ProofOffer = freshproof.ProofOffer
)

// The errors of the wallet proofs.
var (
	ErrNoProofKit       = freshproof.ErrNoProofKit
	ErrNoChallenge      = freshproof.ErrNoChallenge
	ErrUnasked          = freshproof.ErrUnasked
	ErrChallengeChanged = freshproof.ErrChallengeChanged
	ErrNoRenewal        = freshproof.ErrNoRenewal
	ErrNoOffer          = freshproof.ErrNoOffer
)

// SameWallet is freshproof.SameWallet.
func SameWallet(a peerproof.Assessment, k party.WalletKey) bool { return freshproof.SameWallet(a, k) }

func (n Node) proofs() freshproof.Service {
	return freshproof.Service{Intake: n.intake(), Proofs: n.Proofs, Tip: n.Chain.Tip}
}

// AskProof is freshproof.Service.AskProof.
func (n Node) AskProof(ctx context.Context, name string, lifetime time.Duration) (walletproof.Challenge, error) {
	return n.proofs().AskProof(ctx, name, lifetime)
}

// ProofRequests is freshproof.Service.ProofRequests.
func (n Node) ProofRequests(ctx context.Context) ([]ProofRequest, error) {
	return n.proofs().ProofRequests(ctx)
}

// ProofRequestOf is freshproof.Service.ProofRequestOf.
func (n Node) ProofRequestOf(ctx context.Context, name string) (ProofRequest, error) {
	return n.proofs().ProofRequestOf(ctx, name)
}

// InspectProof is freshproof.Service.InspectProof.
func (n Node) InspectProof(ctx context.Context, r ProofRequest, a party.ProofAnswer) (peerproof.Assessment, error) {
	return n.proofs().InspectProof(ctx, r, a)
}

// AnswerProof is freshproof.Service.AnswerProof.
func (n Node) AnswerProof(ctx context.Context, r ProofRequest, a party.ProofAnswer) (peerproof.Assessment, error) {
	return n.proofs().AnswerProof(ctx, r, a)
}

// PeerProofs is freshproof.Service.PeerProofs.
func (n Node) PeerProofs(ctx context.Context) (map[party.Fingerprint]PeerProof, map[party.Fingerprint]time.Time, error) {
	return n.proofs().PeerProofs(ctx)
}

// AskRenewal is freshproof.Service.AskRenewal.
func (n Node) AskRenewal(ctx context.Context, names []string) ([]OutItem, error) {
	return n.proofs().AskRenewal(ctx, names)
}

// Renewals is freshproof.Service.Renewals.
func (n Node) Renewals(ctx context.Context) (wanted, asked []Renewal, err error) {
	return n.proofs().Renewals(ctx)
}

// DropRenewal is freshproof.Service.DropRenewal.
func (n Node) DropRenewal(ctx context.Context, name string) error {
	return n.proofs().DropRenewal(ctx, name)
}

// ProofOffers is freshproof.Service.ProofOffers.
func (n Node) ProofOffers(ctx context.Context) ([]ProofOffer, error) {
	return n.proofs().ProofOffers(ctx)
}

// DropOffer is freshproof.Service.DropOffer.
func (n Node) DropOffer(ctx context.Context, name string, statement []byte) error {
	return n.proofs().DropOffer(ctx, name, statement)
}

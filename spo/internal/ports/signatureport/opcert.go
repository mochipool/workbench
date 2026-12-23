package signatureport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
)

// OpCertRequest is what an operational certificate is issued over. All of it
// is public. The counter is chosen by the caller: a signer does not keep or
// advance it, so a failed issue consumes nothing.
type OpCertRequest struct {
	KesVKey   []byte // raw 32-byte KES verification key
	Counter   uint64
	KesPeriod uint64
}

// OpCertIssuer signs operational certificates with a pool cold key.
type OpCertIssuer interface {
	keyport.Signer
	// IssueOpCert returns the certificate as a cardano-cli text envelope.
	IssueOpCert(ctx context.Context, cold custody.Key[custody.PoolCold], req OpCertRequest) ([]byte, error)
}

package txport

import (
	"context"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

// TxWitnesser makes a witness for a transaction body with a key the signer
// holds. A software signer signs the body's id; a device parses the body
// and may refuse it, which the plan has already checked for the features
// the body contains (ADR 0008).
type TxWitnesser interface {
	keyport.Signer
	Witness(ctx context.Context, key custody.KeyRef, body txbuild.TxBody) (txbuild.Witness, error)
}

// CheckSigner verifies that a signer's profile and its interfaces agree: it
// must implement the interface of every operation its profile claims. It
// runs in adapter tests and when the binary wires itself, so a profile that
// promises more than the code can do is caught before any use.
func CheckSigner(s keyport.Signer) error {
	p := s.Profile()
	claims := map[custody.Operation]bool{}
	for _, role := range custody.Roles() {
		for _, op := range p.Operations(role) {
			claims[op] = true
		}
	}
	if claims[custody.OpIssueOpCert] {
		if _, ok := s.(signatureport.OpCertIssuer); !ok {
			return fmt.Errorf("signer %q claims %s but does not implement OpCertIssuer", p.Name(), custody.OpIssueOpCert)
		}
	}
	if claims[custody.OpWitnessTx] {
		if _, ok := s.(TxWitnesser); !ok {
			return fmt.Errorf("signer %q claims %s but does not implement TxWitnesser", p.Name(), custody.OpWitnessTx)
		}
	}
	return nil
}

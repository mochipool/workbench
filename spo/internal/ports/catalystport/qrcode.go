package catalystport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/catalyst"
)

// VotingKeyQRSource builds the payload of the Catalyst mobile app's QR code
// for a voting key held in the vault: the extended secret key encrypted with
// the PIN (domain/catalyst). It is a capability of the adapter that may read
// signing keys (ports.Vault); use cases never read the key. The payload is as
// sensitive as the key, because four digits do not resist an offline guess
// (SPO-09a-SEC-002). The caller wipes it.
type VotingKeyQRSource interface {
	VotingKeyQRPayload(ctx context.Context, name string, pin catalyst.PIN) ([]byte, error)
}

// QRCodeRenderer draws a payload as a QR code as text for a terminal
// (SPO-09a-OUT-007). It has no method that writes a file: the release binary
// shows the code on a terminal only (SPO-Xcustody-INV-001).
type QRCodeRenderer interface {
	// Terminal returns the QR code as lines of block characters.
	Terminal(payload []byte) (string, error)
}

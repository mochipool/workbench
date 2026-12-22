package transferport

import "context"

// TransferAttacher stores a file inside the offline transfer file
// (SPO-Ptransfer-OUT-017, OUT-018).
type TransferAttacher interface {
	Attach(ctx context.Context, name string, content []byte) error
}

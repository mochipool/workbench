package signings

import (
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

// explained is a viewer that leaves out of a view what the file beside it explains (a
// mint, a proposal). Who signs is read from the whole body.
type explained interface{ Unexplained() reviewport.TxViewer }

// Required reads who has to sign the transaction tx from its own bytes. Without a
// viewer (a composition that does not decode transactions) nothing is checked.
//
// spec: SPO-Xparty-SEC-841
func Required(v reviewport.TxViewer, tx []byte) (signing.Required, error) {
	if v == nil {
		return signing.Unchecked, nil
	}
	if x, ok := v.(explained); ok {
		v = x.Unexplained()
	}
	wrap := func(err error) (signing.Required, error) {
		return signing.Unchecked, fmt.Errorf("who has to sign the transaction could not be read: %w", err)
	}
	body, err := v.BodyOf(tx)
	if err != nil {
		return wrap(err)
	}
	view, err := v.View(body)
	if err != nil {
		return wrap(err)
	}
	keys, err := signing.KeysOf(view)
	if err != nil {
		return wrap(err)
	}
	scripts, err := v.ScriptsOf(tx)
	if err != nil {
		return wrap(err)
	}
	need, err := signing.RequiredBy(keys, scripts)
	if err != nil {
		return wrap(err)
	}
	return need, nil
}

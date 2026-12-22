package poolops

import (
	"fmt"
	"strings"
	"sync"

	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
)

// ReadFileTx decodes a transaction as the holder of a witness file is shown it, and
// refuses one that cannot be shown in full: the body, the metadata that the body names
// by its hash, and the scripts and actions that explain the body.
//
// spec: SPO-Xparty-PRE-601
func ReadFileTx(v reviewport.TxViewer, tx []byte, network uint8) (txview.TxView, *txview.AuxView, pool.FileParts, error) {
	fail := func(err error) (txview.TxView, *txview.AuxView, pool.FileParts, error) {
		return txview.TxView{}, nil, pool.FileParts{}, err
	}
	body, err := v.BodyOf(tx)
	if err != nil {
		return fail(fmt.Errorf("the transaction body: %w", err))
	}
	view, err := v.View(body)
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrBodyNotDisplayable, err))
	}
	if err := view.CheckNetwork(network); err != nil {
		return fail(err)
	}
	parts, err := PartsOf(v, tx, body, view)
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrBodyNotDisplayable, err))
	}
	left, err := parts.CheckFile(view, network)
	if err != nil {
		return fail(err)
	}
	if len(left) > 0 {
		return fail(fmt.Errorf("%w: %s", ErrBodyNotDisplayable, strings.Join(left, "; ")))
	}
	aux, err := auxViewOf(v, tx, view)
	if err != nil {
		return fail(fmt.Errorf("%w: its metadata: %w", ErrBodyNotDisplayable, err))
	}
	return view, aux, parts, nil
}

// PartsOf reads the parts of a transaction that explain its body, and judges nothing.
func PartsOf(v reviewport.TxViewer, tx, body []byte, view txview.TxView) (p pool.FileParts, err error) {
	if p.Scripts, err = v.ScriptsOf(tx); err != nil {
		return p, err
	}
	if p.Plutus, err = v.PlutusOf(tx); err != nil {
		return p, err
	}
	if len(view.Proposals) > 0 {
		p.Actions, err = v.ActionsOf(body)
	}
	return p, err
}

// CollectionViewer reads the transactions of standalone collections with the rule of
// the witness files, in place of the stricter rule of a request over a session. The
// coordinator asks a viewer for the body of a transaction and then for the view of
// that body, and refuses what the view calls undisplayable; this one leaves out of
// the view what the transaction explains (pool.FileParts.Explained), and refuses the
// rest itself. Whoever is asked anything about the transaction is shown ReadFileTx.
//
// It is for opening and sending a collection. The coordinator that makes requests for
// peers keeps the plain viewer, so that a mint or a proposal never leaves as one.
//
// spec: SPO-Xparty-PRE-601, SPO-Xparty-SEC-600
type CollectionViewer struct {
	reviewport.TxViewer
	NetworkID uint8

	mu sync.Mutex
	tx map[string][]byte // body -> transaction
}

// Unexplained is the viewer that leaves nothing out.
func (c *CollectionViewer) Unexplained() reviewport.TxViewer { return c.TxViewer }

// BodyOf implements reviewport.TxViewer.
func (c *CollectionViewer) BodyOf(tx []byte) ([]byte, error) {
	body, err := c.TxViewer.BodyOf(tx)
	if err == nil {
		c.mu.Lock()
		if c.tx == nil {
			c.tx = map[string][]byte{}
		}
		c.tx[string(body)] = tx
		c.mu.Unlock()
	}
	return body, err
}

// View implements reviewport.TxViewer.
func (c *CollectionViewer) View(body []byte) (txview.TxView, error) {
	c.mu.Lock()
	tx, ok := c.tx[string(body)]
	c.mu.Unlock()
	if !ok {
		return c.TxViewer.View(body)
	}
	view, _, parts, err := ReadFileTx(c.TxViewer, tx, c.NetworkID)
	if err != nil {
		return txview.TxView{}, err
	}
	return parts.Explained(view), nil
}

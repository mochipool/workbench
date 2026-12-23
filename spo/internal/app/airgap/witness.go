package airgap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
	"github.com/mochipool/workbench/spo/internal/ports/transferport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// Witness files inside the transfer file. The computer that holds a collection puts
// the request of an open slot in, the computer with the key signs it in place, and
// the first one takes the witness out into its collection. What the file says about
// itself (its name, its slot, its pool) is a claim: the transaction id is computed,
// and the collection that a witness belongs to verifies it (signing.Session.Fill).

// Refusals of the carried witnesses.
var (
	// ErrNoRequest: no such request is in the transfer file.
	ErrNoRequest = errors.New("the transfer file holds no such signing request")
	// ErrWhichRequest: several requests are open and none was named.
	ErrWhichRequest = errors.New("the transfer file holds several open signing requests: name one")
	// ErrRequestRefused: the request is damaged, or two ask for the same signature.
	ErrRequestRefused = errors.New("the signing request is refused")
	// ErrRepeated: two attachments ask for one signature.
	ErrRepeated = errors.New("two attached files are for the same signature")
	// ErrCarriedSigned: the request was signed already.
	ErrCarriedSigned = errors.New("the signing request is signed already")
	// ErrCarriedIncomplete: a signed witness was not imported.
	ErrCarriedIncomplete = errors.New("some witnesses were not imported")
)

// CarriedWitness is one witness file of the bundle.
type CarriedWitness struct {
	Key  string // the name it is attached under: a label, and nothing more
	Date string
	File []byte
	// Request is the content. All of it is the word of whoever made it.
	Request pool.TransferFile
	// Tx is the transaction, and TxID its id, computed from it.
	Tx   []byte
	TxID chain.TxID
	// Signed: it carries a witness, which verifies over TxID with the key that the
	// file names.
	Signed bool
	// Err says why it is neither signed nor imported.
	Err error
}

// CarriedWitnesses reads the witness files of a bundle.
type CarriedWitnesses struct {
	Bundle transferport.BundleReader
	TxIDs  txport.TxIDCalculator
	Viewer reviewport.TxViewer
	// Network is the network id of this workspace: 1 for mainnet, 0 for a testnet.
	Network uint8
}

// Run lists them, ascending by key. A damaged one is in the list, with the reason;
// it hides none of the others.
//
// spec: SPO-Xparty-SEC-581, SPO-Xparty-SEC-582
func (uc CarriedWitnesses) Run(ctx context.Context) ([]CarriedWitness, error) {
	if uc.Bundle == nil || uc.TxIDs == nil || uc.Viewer == nil {
		return nil, fmt.Errorf("%w: a bundle, a transaction id calculator and a viewer are needed", ErrMisconfigured)
	}
	b, found, err := uc.Bundle.ReadBundle(ctx)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, transfer.ErrNoFile
	}
	files, err := b.WitnessFiles()
	if err != nil {
		return nil, err
	}
	out := make([]CarriedWitness, 0, len(files))
	for _, f := range files {
		c := CarriedWitness{Key: f.Key, Date: f.Date}
		if c.File, c.Err = b.WitnessContent(f.Key); c.Err == nil {
			c.Err = uc.read(&c)
		}
		out = append(out, c)
	}
	// One signature is asked for once. Which of two is meant is not guessed.
	type slot struct {
		kind       signing.Type
		id         uint64
		ticker, nm string
	}
	seen := map[slot]int{}
	for i, c := range out {
		if c.Request.ID == 0 {
			continue // not read
		}
		s := slot{c.Request.Type, c.Request.ID, c.Request.PoolMetaTicker, c.Request.SigningName}
		j, again := seen[s]
		if !again {
			seen[s] = i
			continue
		}
		out[i].Err = errors.Join(c.Err, fmt.Errorf("%w: %q and %q", ErrRepeated, out[j].Key, c.Key))
		if !errors.Is(out[j].Err, ErrRepeated) {
			out[j].Err = errors.Join(out[j].Err, fmt.Errorf("%w: %q and %q", ErrRepeated, out[j].Key, c.Key))
		}
	}
	return out, nil
}

func (uc CarriedWitnesses) read(c *CarriedWitness) error {
	tf, err := pool.ParseTransferFile(c.File)
	if err != nil {
		return err
	}
	c.Request = tf
	if c.Tx, err = pool.ParseTxEnvelope(tf.TxBody); err != nil {
		return fmt.Errorf("the transaction: %w", err)
	}
	if c.TxID, err = uc.TxIDs.TransactionID(c.Tx); err != nil {
		return fmt.Errorf("the transaction: %w", err)
	}
	body, err := uc.Viewer.BodyOf(c.Tx)
	if err != nil {
		return fmt.Errorf("the transaction: %w", err)
	}
	view, err := uc.Viewer.View(body)
	if err != nil {
		return fmt.Errorf("the transaction: %w", err)
	}
	if err := view.CheckNetwork(uc.Network); err != nil {
		return err
	}
	if view.TTL == nil || *view.TTL != tf.TTL {
		return errors.New("the end of its validity is not the one of its transaction")
	}
	if _, err := tf.AskedKey(); err != nil {
		return err
	}
	if tf.Signed() {
		if err := tf.CheckWitness(c.TxID); err != nil {
			return fmt.Errorf("the witness does not verify: %w", err)
		}
		c.Signed = true
	}
	return nil
}

// PutOutcome says what Put did.
type PutOutcome string

// The outcomes.
const (
	PutAdded     PutOutcome = "added"
	PutUnchanged PutOutcome = "unchanged"
	PutReplaced  PutOutcome = "replaced"
)

// PutWitness attaches the request of an open slot. The file is made from the stored
// collection, so putting it in twice changes nothing; an attachment of that name
// that carries a witness is not overwritten.
type PutWitness struct {
	Bundle transferport.BundleStore
	Clock  ports.Clock
}

// Run attaches file under name, which ends in transfer.WitnessSuffix.
//
// spec: SPO-Xparty-IF-580
func (uc PutWitness) Run(ctx context.Context, name string, file []byte) (PutOutcome, error) {
	if uc.Bundle == nil {
		return "", fmt.Errorf("%w: a bundle is needed", ErrMisconfigured)
	}
	if !strings.HasSuffix(name, transfer.WitnessSuffix) || len(file) > transfer.MaxWitnessBytes {
		return "", fmt.Errorf("%w: %q is not a witness file", ErrMisconfigured, name)
	}
	b, found, err := uc.Bundle.ReadBundle(ctx)
	if err != nil {
		return "", err
	}
	if !found {
		return "", transfer.ErrNoFile
	}
	out := PutAdded
	have, err := b.WitnessContent(name)
	switch {
	case errors.Is(err, transfer.ErrNoSuchFile):
	case err == nil && sameRequest(have, file):
		return PutUnchanged, nil
	default:
		if tf, perr := pool.ParseTransferFile(have); err == nil && perr == nil && tf.Signed() {
			return "", fmt.Errorf("%w: %q", ErrCarriedSigned, name)
		}
		out = PutReplaced
	}
	date := now(uc.Clock)
	return out, uc.Bundle.MutateBundle(ctx, func(nb *transfer.Bundle) error {
		if err := nb.Usable(); err != nil {
			return err
		}
		if out == PutReplaced && err == nil {
			return nb.ReplaceWitness(name, have, file, date)
		}
		if _, err := nb.WitnessContent(name); out == PutAdded && !errors.Is(err, transfer.ErrNoSuchFile) {
			return fmt.Errorf("%w: %q", transfer.ErrAttachmentChanged, name)
		}
		return nb.Attach(name, file, date)
	})
}

// sameRequest says whether two witness files ask for the same, whenever they were
// made.
func sameRequest(a, b []byte) bool {
	x, errA := pool.ParseTransferFile(a)
	y, errB := pool.ParseTransferFile(b)
	x.DateCreated, y.DateCreated = "", ""
	return errA == nil && errB == nil && bytes.Equal(x.Render(), y.Render())
}

// SignCarried signs one request of the bundle in place. Sign is the use case that
// signs a witness file wherever it comes from (poolops.SignWitnessFile): it decodes
// the body, shows it and asks. This one only chooses the request and carries the
// answer back.
type SignCarried struct {
	List   CarriedWitnesses
	Bundle transferport.BundleMutator
	Clock  ports.Clock
	Sign   func(ctx context.Context, file []byte) (signed []byte, err error)
}

// Run signs the request named which, or the only open one when which is empty.
//
// spec: SPO-Xparty-IF-580, SPO-Xparty-SEC-581, SPO-Xparty-SEC-582
func (uc SignCarried) Run(ctx context.Context, which string) (CarriedWitness, error) {
	if uc.Bundle == nil || uc.Sign == nil {
		return CarriedWitness{}, fmt.Errorf("%w: a bundle and a signer are needed", ErrMisconfigured)
	}
	all, err := uc.List.Run(ctx)
	if err != nil {
		return CarriedWitness{}, err
	}
	c, err := choose(all, which)
	if err != nil {
		return c, err
	}
	signed, err := uc.Sign(ctx, c.File)
	if err != nil {
		return c, err
	}
	was, date := c.File, now(uc.Clock)
	if err := uc.Bundle.MutateBundle(ctx, func(b *transfer.Bundle) error { return b.ReplaceWitness(c.Key, was, signed, date) }); err != nil {
		return c, fmt.Errorf("the signature was made and is not in the transfer file: %w", err)
	}
	c.File, c.Signed = signed, true
	return c, nil
}

func choose(all []CarriedWitness, which string) (CarriedWitness, error) {
	var open []CarriedWitness
	for _, c := range all {
		if which != "" && (c.Key == which || strings.TrimSuffix(c.Key, transfer.WitnessSuffix) == which) {
			switch {
			case c.Err != nil:
				return c, fmt.Errorf("%w: %w", ErrRequestRefused, c.Err)
			case c.Signed:
				return c, fmt.Errorf("%w: %q", ErrCarriedSigned, c.Key)
			}
			return c, nil
		}
		if c.Err == nil && !c.Signed {
			open = append(open, c)
		}
	}
	switch {
	case which != "":
		return CarriedWitness{}, fmt.Errorf("%w: %q", ErrNoRequest, which)
	case len(open) == 0:
		return CarriedWitness{}, fmt.Errorf("%w that is open", ErrNoRequest)
	case len(open) > 1:
		names := make([]string, len(open))
		for i, c := range open {
			names[i] = fmt.Sprintf("%q", c.Key)
		}
		return CarriedWitness{}, fmt.Errorf("%w: %s", ErrWhichRequest, strings.Join(names, ", "))
	}
	return open[0], nil
}

// ImportOutcome is what became of a signed witness.
type ImportOutcome struct {
	Carried CarriedWitness
	// Already: the collection held this very witness.
	Already bool
	Err     error
}

// ImportCarried takes the signed witnesses into their collections. Import finds the
// collection and verifies the witness against it; when it accepts, the attachment is
// removed. One that is refused stays, and stops none of the others.
type ImportCarried struct {
	List   CarriedWitnesses
	Bundle transferport.BundleMutator
	Clock  ports.Clock
	Import func(ctx context.Context, c CarriedWitness) (already bool, err error)
}

// Run imports them all, or with want only those it accepts. Requests that are still
// open are left alone and not reported.
//
// spec: SPO-Xparty-IF-581, SPO-Xparty-SEC-581, SPO-Xparty-SEC-582, SPO-Xparty-INV-583
func (uc ImportCarried) Run(ctx context.Context, want func(CarriedWitness) bool) ([]ImportOutcome, error) {
	if uc.Bundle == nil || uc.Import == nil {
		return nil, fmt.Errorf("%w: a bundle and an importer are needed", ErrMisconfigured)
	}
	all, err := uc.List.Run(ctx)
	if err != nil {
		return nil, err
	}
	var out []ImportOutcome
	var problems []error
	for _, c := range all {
		if want != nil && !want(c) || c.Err == nil && !c.Signed {
			continue
		}
		o := ImportOutcome{Carried: c, Err: c.Err}
		if o.Err == nil {
			o.Already, o.Err = uc.Import(ctx, c)
		}
		if o.Err == nil {
			date := now(uc.Clock)
			if err := uc.Bundle.MutateBundle(ctx, func(b *transfer.Bundle) error { return b.TakeWitness(c.Key, c.File, date) }); err != nil {
				o.Err = fmt.Errorf("it is in the collection, but the transfer file still holds it: %w", err)
			}
		}
		if o.Err != nil {
			problems = append(problems, fmt.Errorf("%q: %w", c.Key, o.Err))
		}
		out = append(out, o)
	}
	if len(problems) > 0 {
		return out, fmt.Errorf("%w: %w", ErrCarriedIncomplete, errors.Join(problems...))
	}
	return out, nil
}

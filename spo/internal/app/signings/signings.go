// Package signings keeps signing sessions in the workspace store. A registration's is
// in the pool's descriptor under `regWitness`, where the upstream scripts read and
// continue it; any other is a record of its own, of the same form. Which of the two it
// is makes no difference to the rules (domain/signing) or to the use cases.
package signings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/signingport"
)

// From reads the sessions as the transaction r sees them.
func From(r ports.NamedReader, ids ports.TxIDCalculator) signingport.Reader { return reader{r, ids} }

// In is the repository within the transaction w.
func In(w ports.NamedWriter, ids ports.TxIDCalculator) signingport.Repository {
	return repository{reader{w, ids}, w}
}

// NamedRef is the artefact that holds the session.
func NamedRef(ref signing.Ref) (ports.NamedRef, error) {
	switch ref.Kind {
	case signing.KindPool:
		return ports.NamedRef{Name: ref.Name, Kind: ports.PoolDescriptor}, nil
	case signing.KindStandalone:
		return ports.NamedRef{Name: ref.Name, Kind: ports.MultisigCollection}, nil
	}
	return ports.NamedRef{}, fmt.Errorf("collection kind %q", ref.Kind)
}

type reader struct {
	r   ports.NamedReader
	ids ports.TxIDCalculator
}

type repository struct {
	reader
	w ports.NamedWriter
}

// spec: SPO-Xparty-INV-840
func (x reader) Load(ref signing.Ref) (signingport.Record, error) {
	at, err := NamedRef(ref)
	if err != nil {
		return signingport.Record{}, err
	}
	raw, err := x.r.Get(at)
	if errors.Is(err, ports.ErrNotFound) {
		return signingport.Record{}, signingport.ErrNone
	}
	if err != nil {
		return signingport.Record{}, err
	}
	var rec signingport.Record
	var s *signing.Session
	if ref.Kind == signing.KindPool {
		d, err := pool.ParseDescriptor(raw)
		if err != nil {
			return signingport.Record{}, err
		}
		if s, err = d.Collection(x.ids.TransactionID); err != nil {
			return signingport.Record{}, err
		}
	} else {
		var doc document
		if err := json.Unmarshal(raw, &doc); err != nil {
			return signingport.Record{}, fmt.Errorf("%w: %v", signing.ErrMalformed, err)
		}
		rec.About = doc.Collected
		if s, err = pool.DecodeSession(doc.RegWitness, x.ids.TransactionID); err != nil {
			return signingport.Record{}, err
		}
	}
	if s == nil {
		return signingport.Record{}, signingport.ErrNone
	}
	rec.Session = *s
	if rec.About != nil {
		if rec.Session, err = s.MarkScripts(*rec.About); err != nil {
			return signingport.Record{}, err
		}
	}
	return rec, nil
}

// document is a session that is no pool's.
type document struct {
	Collected  *signing.Collected `json:"collected,omitempty"`
	RegWitness json.RawMessage    `json:"regWitness"`
}

func render(rec signingport.Record) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(document{rec.About, pool.EncodeSession(rec.Session)})
	return b.Bytes(), err
}

// spec: SPO-Xparty-INV-014, SPO-Xparty-INV-840, SPO-Xparty-INV-845
func (x repository) Save(ref signing.Ref, rec signingport.Record, from uint64) error {
	at, err := NamedRef(ref)
	if err != nil {
		return err
	}
	now := uint64(0)
	switch stored, err := x.Load(ref); {
	case err == nil:
		// Versions begin at 1 in every session: one that was discarded and opened again
		// since may have come to the same number.
		if now = stored.Session.Version; now == from && (stored.Session.ID != rec.Session.ID || stored.Session.Body.ID != rec.Session.Body.ID) {
			return fmt.Errorf("%w: another one was opened in its place", signing.ErrVersionConflict)
		}
	case !errors.Is(err, signingport.ErrNone):
		return err
	}
	if now != from {
		return fmt.Errorf("%w: it is at version %d here, and was read at %d", signing.ErrVersionConflict, now, from)
	}
	if ref.Kind != signing.KindPool {
		b, err := render(rec)
		if err != nil {
			return err
		}
		return x.w.Put(at, b)
	}
	d, err := x.descriptor(at)
	if err != nil {
		return err
	}
	d.SetCollection(rec.Session)
	return x.w.Put(at, d.Render())
}

func (x repository) descriptor(at ports.NamedRef) (*pool.Descriptor, error) {
	raw, err := x.w.Get(at)
	if err != nil {
		return nil, err
	}
	return pool.ParseDescriptor(raw)
}

func (x repository) Clear(ref signing.Ref) error {
	at, err := NamedRef(ref)
	if err != nil {
		return err
	}
	if ok, err := x.w.Exists(at); err != nil || !ok {
		return err
	}
	if ref.Kind != signing.KindPool {
		return x.w.Delete(at)
	}
	d, err := x.descriptor(at)
	if err != nil || !d.Has(pool.FieldRegWitness) {
		return err
	}
	d.ClearCollection()
	return x.w.Put(at, d.Render())
}

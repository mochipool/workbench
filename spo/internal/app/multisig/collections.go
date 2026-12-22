package multisig

import (
	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/signingport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// CollectionRef says where a signing session is kept: beside a pool
// (the registration RegisterPool opened), or on its own for
// any other transaction.
type CollectionRef = signing.Ref

// The two places a session lives.
const (
	KindPool       = signing.KindPool
	KindStandalone = signing.KindStandalone
)

// ErrNoCollection: nothing is stored under the reference.
var ErrNoCollection = signingport.ErrNone

// loaded is a session with what is needed to write it back.
type loaded struct {
	ref   CollectionRef
	coll  signing.Session
	about *signing.Collected
	from  uint64 // the version that was read; 0 for a new session
}

func (n Node) collectionRef(ref CollectionRef) (ports.NamedRef, error) { return signings.NamedRef(ref) }

// loadCollection reads the session under ref. The body hash is recomputed
// from the stored body, not trusted.
func (n Node) loadCollection(r ports.NamedReader, txids txport.TxIDCalculator, ref CollectionRef) (loaded, error) {
	rec, err := signings.From(r, txids).Load(ref)
	return loaded{ref: ref, coll: rec.Session, about: rec.About, from: rec.Session.Version}, err
}

// saveCollection writes the session back where it came from, unless another writer
// changed it.
func (c Coordinator) saveCollection(w ports.NamedWriter, l loaded) error {
	return signings.In(w, c.TxIDs).Save(l.ref, signingport.Record{Session: l.coll, About: l.about}, l.from)
}

// collectionID is the 16-byte id a session carries on the wire (signing.WireID).
func collectionID(ref CollectionRef, c signing.Session) party.CollectionID {
	return signing.WireID(ref, c)
}

// CollectionID is the wire id of the session under ref, for callers that
// need to name it (a CLI listing requests, a test).
func CollectionID(ref CollectionRef, c signing.Session) party.CollectionID {
	return collectionID(ref, c)
}

package pool

import (
	"encoding/json"
	"fmt"
)

// fieldCollected is beside `regWitness` in the document of a standalone collection.
const fieldCollected = "collected"

// Collected is what the coordinator keeps beside a standalone collection to send
// its transaction later. It holds names, addresses and the words of the transfer
// file's queue entry: display and bookkeeping, and nothing that a signature or a
// decision rests on. The transaction is the stored body.
type Collected struct {
	Kind string `json:"kind"` // "pool retirement", "vote", ...
	// Pool names the pool whose cold key has a slot, "" for none.
	Pool        string      `json:"pool,omitempty"`
	Type        string      `json:"type"`
	FromName    string      `json:"fromName"`
	FromAddr    string      `json:"fromAddr"`
	ToName      string      `json:"toName,omitempty"`
	ToAddr      string      `json:"toAddr,omitempty"`
	Description string      `json:"description,omitempty"`
	Extra       [][2]string `json:"extra,omitempty"`
	// Consumes are the artefacts (name, kind) that sending uses up.
	Consumes [][2]string `json:"consumes,omitempty"`
	// Keys are the public key envelopes (slot, JSON) of slots whose key is not
	// stored under their name.
	Keys [][2]string `json:"keys,omitempty"`
	// Notes say what was not checked when the transaction was built.
	Notes []string `json:"notes,omitempty"`
}

// SetCollected stores c in the document of a standalone collection.
func (d *Descriptor) SetCollected(c Collected) { d.doc.setAny(fieldCollected, c) }

// Collected reads it back; a collection without one has the zero value.
func (d *Descriptor) Collected() (Collected, error) {
	var c Collected
	raw, ok := d.doc.vals[fieldCollected]
	if !ok {
		return c, nil
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("%w: %s", ErrBadCollection, fieldCollected)
	}
	return c, nil
}

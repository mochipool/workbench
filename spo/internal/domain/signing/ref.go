package signing

import (
	"encoding/binary"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// Ref says where a session is kept: beside the pool whose registration it is, or
// under a name of its own.
type Ref struct {
	Kind string `json:"kind"` // KindPool or KindStandalone
	Name string `json:"name"` // the pool's name, or the session's
}

// The two places a session lives.
const (
	KindPool       = "pool"
	KindStandalone = "standalone"
)

// WireID is the 16-byte id a session carries in envelopes. It is
// derived from where the session lives, its own id and its body hash, so
// a registration that is discarded and made again has another id, and no
// response to the old one can be taken for the new one.
//
// spec: SPO-Xparty-INV-840
func WireID(ref Ref, s Session) (id [16]byte) {
	h, _ := blake2b.New256(nil) // fails only for a key
	h.Write([]byte("spo/collection/v1\x00" + ref.Kind + "\x00" + ref.Name + "\x00"))
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], s.ID)
	h.Write(u[:])
	h.Write(s.Body.ID[:])
	copy(id[:], h.Sum(nil))
	return id
}

// BodyID is the hash of a transaction body: what every witness of a session signs.
func BodyID(body []byte) chain.TxID { return blake2b.Sum256(body) }

// Collected is what is kept beside a session of its own to send its transaction
// later. It holds names, addresses and the words of the transfer file's queue entry:
// display and bookkeeping, and nothing that a signature or a decision rests on. The
// transaction is the stored body.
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
	// Needed is set for a payment out of a shared wallet: how many of the slots, which
	// are all payment keys of its members, sign it (Session.Needed).
	Needed int `json:"needed,omitempty"`
	// Notes say what was not checked when the transaction was built.
	Notes []string `json:"notes,omitempty"`
}

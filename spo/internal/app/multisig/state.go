package multisig

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// ---- the coordinator's record -----------------------------------------------

var (
	coordRef  = ports.NamedRef{Name: "state", Kind: ports.MultisigCoordinator}
	signerRef = ports.NamedRef{Name: "state", Kind: ports.MultisigSigner}
)

// slotState is what the coordinator knows of the request for one slot.
type slotState struct {
	LastRequest string `json:"lastRequest,omitempty"` // hex message id of the request last sent
	RequestedAt int64  `json:"requestedAt,omitempty"`
	Expires     int64  `json:"expires,omitempty"`
	To          string `json:"to,omitempty"`      // hex fingerprint the request was sealed to
	Refusal     string `json:"refusal,omitempty"` // the signer's last refusal, as text
	// Answered is the hex message id of the response or refusal accepted for
	// the slot. The same envelope arriving again (the signer answers a
	// re-sent request with its stored response) is acknowledged, not refused
	// as a replay (SPO-Xparty-INV-017).
	Answered string `json:"answered,omitempty"`
	// UncheckedAt: the signer's device said that the request arrived and that it
	// could not look at the chain to check it (SPO-Xparty-INV-201). Not an answer.
	UncheckedAt int64 `json:"uncheckedAt,omitempty"`
	// WithdrawnFrom holds the hex fingerprints of the parties whose request for the
	// slot was taken back: an answer of theirs is late, not an impersonation.
	WithdrawnFrom []string `json:"withdrawnFrom,omitempty"`
}

type collState struct {
	ID     string            `json:"id"` // hex of the wire collection id
	Ref    CollectionRef     `json:"ref"`
	Slots  map[int]slotState `json:"slots,omitempty"`
	Closed string            `json:"closed,omitempty"` // outcome announced to the signers
	// Body is the hex transaction id (the body hash) of the collection when it
	// was first requested: what a "submitted" notice names, and how a sweep
	// tells a submission from a discard once the collection is gone.
	Body string `json:"body,omitempty"`
}

type coordState struct {
	Collections []collState `json:"collections"`
}

func readJSON(r ports.NamedReader, ref ports.NamedRef, v any) error {
	b, err := r.Get(ref)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("the %s record is corrupt: %w", ref.Kind, err)
	}
	return nil
}

func writeJSON(w ports.NamedWriter, ref ports.NamedRef, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.Put(ref, b)
}

func readCoord(r ports.NamedReader) (coordState, error) {
	var s coordState
	err := readJSON(r, coordRef, &s)
	for i := range s.Collections {
		if s.Collections[i].Slots == nil {
			s.Collections[i].Slots = map[int]slotState{}
		}
	}
	return s, err
}

func (s *coordState) find(id party.CollectionID) *collState {
	h := hexColl(id)
	for i := range s.Collections {
		if s.Collections[i].ID == h {
			return &s.Collections[i]
		}
	}
	return nil
}

// isAnswer reports whether id is the message id of an accepted response or
// refusal of any slot.
func (s *coordState) isAnswer(id string) bool {
	for _, cs := range s.Collections {
		for _, ss := range cs.Slots {
			if ss.Answered == id {
				return true
			}
		}
	}
	return false
}

// answeredBy reports whether id is the accepted answer of that very slot.
func (s *coordState) answeredBy(cid party.CollectionID, slot party.SlotID, id string) bool {
	cs := s.find(cid)
	return cs != nil && cs.Slots[int(slot)].Answered == id
}

// track adds a collection to the state if it is not there and returns it.
func (s *coordState) track(id party.CollectionID, ref CollectionRef) *collState {
	if c := s.find(id); c != nil {
		return c
	}
	s.Collections = append(s.Collections, collState{ID: hexColl(id), Ref: ref, Slots: map[int]slotState{}})
	return &s.Collections[len(s.Collections)-1]
}

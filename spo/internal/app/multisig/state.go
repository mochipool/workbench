package multisig

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mochipool/workbench/spo/internal/domain/signing"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// ---- the coordinator's record -----------------------------------------------

var (
	coordRef  = ports.NamedRef{Name: "state", Kind: ports.MultisigCoordinator}
	signerRef = ports.NamedRef{Name: "state", Kind: ports.MultisigSigner}
)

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

func readCoord(r ports.NamedReader) (signing.Asked, error) {
	var s signing.Asked
	err := readJSON(r, coordRef, &s) // before s is read: Go leaves the order of the two results open
	return s, err
}

// Declined reports the slots of a collection whose signer was asked and answered no.
// Asking again, or asking somebody else, ends that.
func Declined(r ports.NamedReader, c signing.Session) (map[int]bool, error) {
	st, err := readCoord(r)
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, cs := range st.Collections {
		if cs.Body != hexHash([32]byte(c.Body.ID)) || cs.Closed != "" {
			continue
		}
		for i, q := range cs.Slots {
			if q.Refusal != "" && i < len(c.Slots) && !c.Slots[i].Filled() {
				out[i] = true
			}
		}
	}
	return out, nil
}

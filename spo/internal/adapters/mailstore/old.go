package mailstore

import (
	"encoding/json"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
)

// oldItem is an item of the first form: the fields that were replaced, and the others
// as they are still.
type oldItem struct {
	mail.OutItem
	Rotation   bool   `json:"rotation"`
	Collection string `json:"collection"`
	Slot       int    `json:"slot"`
	ColdKey    bool   `json:"coldKey"`
}

// item is the item as it is now. The first form had no word for an answer that
// settles: that was every signing request. Only a rotation's announcement was ever
// marked as one; the mark on anything else is not believed.
func (o oldItem) item() mail.OutItem {
	it := o.OutItem
	it.Subject = mail.Subject(signing.Subject(o.Collection, o.Slot))
	it.NeverOverNetwork = o.ColdKey
	it.SealedByOldIdentity = o.Rotation && it.Type == string(party.TypeRotation)
	it.AnswerSettles = it.Type == string(party.TypeSigningRequest)
	return it
}

func decodeOld(b []byte) ([]mail.OutItem, error) {
	var old []oldItem
	if err := json.Unmarshal(b, &old); err != nil || old == nil {
		return nil, err
	}
	items := make([]mail.OutItem, 0, len(old))
	for _, o := range old {
		items = append(items, o.item())
	}
	return items, nil
}

package mailstore

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// store is the one record.
type store struct {
	ports.NamedWriter
	b []byte
}

func (s *store) Get(ref ports.NamedRef) ([]byte, error) {
	if ref != outboxRef || s.b == nil {
		return nil, ports.ErrNotFound
	}
	return s.b, nil
}

func (s *store) Put(ref ports.NamedRef, b []byte) error {
	if ref != outboxRef {
		return errors.New("another record")
	}
	s.b = b
	return nil
}

func loadItems(t *testing.T, record string) []mail.OutItem {
	t.Helper()
	b, err := Outboxes{}.Load(&store{b: []byte(record)})
	if err != nil {
		t.Fatal(err)
	}
	return b.Items()
}

func saved(t *testing.T, items []mail.OutItem) string {
	t.Helper()
	s := &store{}
	if err := (Outboxes{}).Save(s, mail.RestoreOutbox(items)); err != nil {
		t.Fatal(err)
	}
	return string(s.b)
}

// itemOfV1 is the stored item as the versions before the second form declared it, a
// copy that stays: what they did with a record is tried with it.
type itemOfV1 struct {
	ID            string            `json:"id"`
	To            string            `json:"to"`
	Type          string            `json:"type"`
	From          string            `json:"from,omitempty"`
	Rotation      bool              `json:"rotation,omitempty"`
	Collection    string            `json:"collection,omitempty"`
	Slot          int               `json:"slot,omitempty"`
	Expires       int64             `json:"expires"`
	TTL           uint64            `json:"ttl,omitempty"`
	Envelope      []byte            `json:"envelope"`
	Text          string            `json:"text,omitempty"`
	Padded        []byte            `json:"padded,omitempty"`
	Sent          bool              `json:"sent,omitempty"`
	Delivered     bool              `json:"delivered,omitempty"`
	ColdKey       bool              `json:"coldKey,omitempty"`
	Refused       *mail.OutRefusal  `json:"refused,omitempty"`
	QueuedAt      int64             `json:"queuedAt,omitempty"`
	SentAt        int64             `json:"sentAt,omitempty"`
	WrittenAt     int64             `json:"writtenAt,omitempty"`
	AckedAt       int64             `json:"ackedAt,omitempty"`
	LastTry       int64             `json:"lastTry,omitempty"`
	Tries         int               `json:"tries,omitempty"`
	Leaving       int               `json:"leaving,omitempty"`
	WithdrawnAt   int64             `json:"withdrawnAt,omitempty"`
	ByOperator    bool              `json:"byOperator,omitempty"`
	LeftBefore    bool              `json:"leftBefore,omitempty"`
	DeclinedAt    int64             `json:"declinedAt,omitempty"`
	DeclineReason string            `json:"declineReason,omitempty"`
	Expired       bool              `json:"expired,omitempty"`
	UncheckedAt   int64             `json:"uncheckedAt,omitempty"`
	Notice        bool              `json:"notice,omitempty"`
	Holders       []mail.ItemHolder `json:"holders,omitempty"`
	About         string            `json:"about,omitempty"`
}

// decodeV1 is what those versions did with the bytes of the record.
func decodeV1(b []byte) (items []itemOfV1, err error) {
	err = json.Unmarshal(b, &items)
	return items, err
}

// fullV1 has a value in every field, no two alike.
func fullV1() itemOfV1 {
	return itemOfV1{ID: "id", To: "to", Type: "Note", From: "from", Rotation: true, Collection: "c1c1", Slot: 4, Expires: 1, TTL: 2, Envelope: []byte("sealed"), Text: "text",
		Padded: []byte("padded"), Sent: true, Delivered: true, ColdKey: true, Refused: &mail.OutRefusal{At: 3, Via: "network", Reason: "no"}, QueuedAt: 4, SentAt: 5, WrittenAt: 6,
		AckedAt: 7, LastTry: 8, Tries: 9, Leaving: 10, WithdrawnAt: 11, ByOperator: true, LeftBefore: true, DeclinedAt: 12, DeclineReason: "reason", Expired: true, UncheckedAt: 13,
		Notice: true, Holders: []mail.ItemHolder{{Keeper: "k", AskedAt: 14, HeldAt: 15, Ended: true}}, About: "about"}
}

// Every field of an item of the first form arrives: those that stayed under their
// name, and the four that went as the subject and the flags.
//
// spec: SPO-Xmail-INV-870
func TestAnItemOfTheFirstForm(t *testing.T) {
	old := fullV1()
	ov := reflect.ValueOf(old)
	raw, err := json.Marshal([]itemOfV1{old})
	if err != nil {
		t.Fatal(err)
	}
	got := loadItems(t, string(raw))
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	nv := reflect.ValueOf(got[0])
	went := map[string]bool{"Rotation": true, "Collection": true, "Slot": true, "ColdKey": true}
	came := map[string]bool{"Subject": true, "NeverOverNetwork": true, "SealedByOldIdentity": true, "AnswerSettles": true}
	for i := range ov.NumField() {
		name := ov.Type().Field(i).Name
		if ov.Field(i).IsZero() {
			t.Errorf("the test has no value for %s", name)
		}
		if f := nv.FieldByName(name); f.IsValid() == went[name] || (f.IsValid() && !reflect.DeepEqual(f.Interface(), ov.Field(i).Interface())) {
			t.Errorf("%s: %v", name, f)
		}
	}
	for i := range nv.NumField() {
		if name := nv.Type().Field(i).Name; !came[name] && !ov.FieldByName(name).IsValid() {
			t.Errorf("%s is neither of the first form nor made from it", name)
		}
	}

	for _, c := range []struct {
		name       string
		typ        party.Type
		collection string
		slot       int
		cold, rot  bool
		want       mail.OutItem
	}{
		{"nothing", party.TypeNote, "", 0, false, false, mail.OutItem{}},
		{"a request", party.TypeSigningRequest, "c1", 2, false, false, mail.OutItem{Subject: "c1/2", AnswerSettles: true}},
		{"a request of the first slot", party.TypeSigningRequest, "c1", 0, false, false, mail.OutItem{Subject: "c1/0", AnswerSettles: true}},
		{"a request for a cold key", party.TypeSigningRequest, "c1", 1, true, false, mail.OutItem{Subject: "c1/1", AnswerSettles: true, NeverOverNetwork: true}},
		{"a cold answer", party.TypeSigningResponse, "c1", 1, true, false, mail.OutItem{Subject: "c1/1", NeverOverNetwork: true}},
		{"a refusal", party.TypeSigningRefusal, "c1", 1, false, false, mail.OutItem{Subject: "c1/1"}},
		{"a closing notice", party.TypeCollectionClosed, "c1", 0, false, false, mail.OutItem{Subject: "c1/0"}},
		{"an announcement", party.TypeRotation, "", 0, false, true, mail.OutItem{SealedByOldIdentity: true}},
		{"an announcement without its mark", party.TypeRotation, "", 0, false, false, mail.OutItem{}},
		{"a mark on what announces nothing", party.TypeNote, "", 0, false, true, mail.OutItem{}},
	} {
		raw, err := json.Marshal([]itemOfV1{{ID: "id", To: "to", Type: string(c.typ), Collection: c.collection, Slot: c.slot, ColdKey: c.cold, Rotation: c.rot, Expires: 9, Envelope: []byte("e")}})
		if err != nil {
			t.Fatal(err)
		}
		c.want.ID, c.want.To, c.want.Type, c.want.Expires, c.want.Envelope = "id", "to", string(c.typ), 9, []byte("e")
		if got := loadItems(t, string(raw)); len(got) != 1 || !reflect.DeepEqual(got[0], c.want) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// What is written is read as it was, and written the same again.
//
// spec: SPO-Xmail-INV-870
func TestTheRecordSurvivesARound(t *testing.T) {
	full := mail.OutItem{Subject: "s", NeverOverNetwork: true, SealedByOldIdentity: true, AnswerSettles: true}
	raw, err := json.Marshal(fullV1())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatal(err)
	}
	for v, i := reflect.ValueOf(full), 0; i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Errorf("the test has no value for %s", v.Type().Field(i).Name)
		}
	}
	for _, items := range [][]mail.OutItem{nil, {}, {full}, {full, {ID: "other"}}} {
		first := saved(t, items)
		got := loadItems(t, first)
		if len(got) != len(items) || (len(items) > 0 && !reflect.DeepEqual(got, items)) {
			t.Errorf("%+v is read as %+v", items, got)
		}
		if again := saved(t, got); again != first {
			t.Errorf("%s is written again as %s", first, again)
		}
	}
	if got := saved(t, nil); got != `{"version":2,"items":null}` {
		t.Error(got)
	}
}

// An earlier program refuses the record, whatever is in it: it would read an item for
// a cold key as one that a connection may carry. Its decoder refuses it, and Load of
// those versions called every such error a corrupt record.
//
// spec: SPO-Xmail-INV-870, SPO-Xparty-PRE-004
func TestAnEarlierProgramRefusesTheRecord(t *testing.T) {
	cold := mail.OutItem{ID: "id", Type: string(party.TypeSigningRequest), Subject: "c1/1", NeverOverNetwork: true, AnswerSettles: true}
	for _, items := range [][]mail.OutItem{nil, {}, {cold}} {
		if got, err := decodeV1([]byte(saved(t, items))); err == nil || len(got) != 0 {
			t.Errorf("%d items: %+v %v", len(items), got, err)
		}
	}
	// The test's decoder does read what those versions wrote.
	raw, err := json.Marshal([]itemOfV1{fullV1()})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeV1(raw); err != nil || !reflect.DeepEqual(got, []itemOfV1{fullV1()}) {
		t.Errorf("%+v %v", got, err)
	}
	// A bare list of new items is what must never be written: the rule would be lost.
	raw, err = json.Marshal([]mail.OutItem{cold})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeV1(raw); err != nil || got[0].ColdKey {
		t.Errorf("the refusal is not needed: %+v %v", got, err)
	}
}

// spec: SPO-Xmail-INV-870
func TestARecordThatIsNotKnownIsRefused(t *testing.T) {
	for record, newer := range map[string]bool{
		`{"version":3,"items":[]}`:           true,
		`{"version":3,"items":"other"}`:      true,
		` {"version":99}`:                    true,
		`{"version":1,"items":[]}`:           false,
		`{"items":[]}`:                       false,
		`{}`:                                 false,
		`{"version":"2","items":[]}`:         false,
		`{"version":2,"items":{}}`:           false,
		`{"version":2,"items":[]`:            false,
		`"text"`:                             false,
		`[{"id":7}]`:                         false,
		`[{"id":"a","slot":"4"}]`:            false,
		`[{"id":"a","coldKey":"true"}]`:      false,
		`[`:                                  false,
		``:                                   false,
		`{"version":2,"items":[{"id":"a"}]]`: false,
	} {
		b, err := Outboxes{}.Load(&store{b: []byte(record)})
		if err == nil || b != nil || errors.Is(err, ErrNewer) != newer {
			t.Errorf("%s: %v %v", record, b, err)
			continue
		}
		if want := map[bool]string{true: "a newer version of spo", false: "the multisig.outbox record is corrupt"}[newer]; !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", record, err)
		}
	}
	for _, empty := range []string{`null`, `[]`, `{"version":2,"items":null}`, `{"version":2,"items":[]}`} {
		if got := loadItems(t, empty); len(got) != 0 {
			t.Errorf("%s: %+v", empty, got)
		}
	}
	if b, err := (Outboxes{}).Load(&store{}); err != nil || b.Items() != nil {
		t.Errorf("no record: %v", err)
	}
}

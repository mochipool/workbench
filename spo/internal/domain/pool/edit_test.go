package pool

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/descriptor-" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The files of testdata were written by the command as it was before the
// descriptor had these methods: the order of the fields, the place of a new one
// and the operator's own fields stay the same byte for byte.
//
// spec: SPO-05a-IF-003, SPO-Xparty-INV-403
func TestDescriptorEditsKeepTheFile(t *testing.T) {
	if got := string(NewDescriptor("p").Render()); got != golden(t, "template") {
		t.Errorf("the template:\n%s", got)
	}
	for _, name := range []string{"marker", "no-marker"} {
		d, err := ParseDescriptor([]byte(golden(t, name+".before")))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range [][2]string{{FieldPledge, "5"}, {FieldMetaName, "A <b> & \"c\""}, {FieldExtendedURL, "https://example.org/ext.json"},
			{FieldRelays, "IP6:2001:db8::1:3001,SRV:_cardano._tcp.example.org"}, {FieldOwner, "a,b:external"}} {
			if err := d.Edit(e[0], e[1]); err != nil {
				t.Fatal(err)
			}
		}
		if got := string(d.Render()); got != golden(t, name+".after") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

// While a signing session is open its transaction is made from the descriptor, so
// no field changes; a value that is refused changes nothing either.
//
// spec: SPO-Xparty-INV-403
func TestDescriptorEditRefuses(t *testing.T) {
	d, err := ParseDescriptor([]byte(golden(t, "marker.before")))
	if err != nil {
		t.Fatal(err)
	}
	before := string(d.Render())
	for _, e := range [][2]string{{FieldPledge, "-1"}, {FieldPoolID, "abc"}, {FieldRegWitness, "{}"}, {FieldName, "q"}, {FieldOwner, "a,a"}, {FieldRelays, "DNS:host"}, {marker, "x"}} {
		if d.Edit(e[0], e[1]) == nil {
			t.Errorf("%v was taken", e)
		}
	}
	if string(d.Render()) != before {
		t.Error("a refusal changed the descriptor")
	}
	d.doc.setAny(FieldRegWitness, map[string]int{"id": 5})
	if err := d.Edit(FieldPledge, "7"); !errors.Is(err, ErrCollectionOpen) || d.Text(FieldPledge) == "7" {
		t.Errorf("with an open session: %v", err)
	}
}

func TestDescriptorPlaceholders(t *testing.T) {
	d := NewDescriptor("p")
	want := []string{FieldOwner, FieldRewards, FieldRelays, FieldMetaName, FieldMetaDesc, FieldMetaTicker, FieldMetaHomepage, FieldMetaURL}
	if got := d.Placeholders(); !reflect.DeepEqual(got, want) || d.CheckEdited() != nil {
		t.Errorf("%v %v", got, d.CheckEdited())
	}
	c := d.Without(FieldPledge)
	if strings.Contains(string(c.Render()), FieldPledge) || d.Text(FieldPledge) == "" {
		t.Error("Without changed the original, or kept the field")
	}
}

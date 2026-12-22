package party

import (
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"reflect"
	"slices"
	"testing"
)

// Every field of a body view is a part that decides a signature, is refused before
// a review (Undisplayable), or is named here as what a review may fold. A field added
// to the view and to none of them fails.
//
// spec: SPO-Xparty-PR-002, SPO-Xparty-PR-003
func TestEveryFieldOfABodyIsJudgedByTheReview(t *testing.T) {
	mayFold := []string{"Inputs", "Outputs", "Fee", "TTL", "ValidFrom", "AuxDataHash", "NetworkID"}
	parts := AuthorityParts()
	owners := map[string]int{}
	ty := reflect.TypeFor[txview.TxView]()
	for i := range ty.NumField() {
		f := ty.Field(i)
		var v txview.TxView
		fill(reflect.ValueOf(&v).Elem().Field(i))
		judged := len(v.Undisplayable()) > 0
		for _, p := range parts {
			only := p.Only(v)
			if !reflect.DeepEqual(only, txview.TxView{}) {
				judged = true
				owners[p.Name]++
				if !reflect.DeepEqual(only, v) {
					t.Errorf("%s changes %s", p.Name, f.Name)
				}
			}
		}
		if judged == slices.Contains(mayFold, f.Name) {
			t.Errorf("%s: judged %v, may be folded %v", f.Name, judged, !judged)
		}
	}
	for _, p := range parts {
		if owners[p.Name] != 1 {
			t.Errorf("%s holds %d fields", p.Name, owners[p.Name])
		}
	}
}

func fill(f reflect.Value) {
	switch f.Kind() {
	case reflect.Slice:
		f.Set(reflect.MakeSlice(f.Type(), 1, 1))
	case reflect.Pointer:
		f.Set(reflect.New(f.Type().Elem()))
	default:
		f.SetUint(1)
	}
}

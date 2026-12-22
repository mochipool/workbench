package cip100

import (
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"

	"strings"
	"testing"
	"unicode/utf8"
)

func seeds(f *testing.F) {
	for _, n := range []string{"cips/cip-0100-example.json", "cips/cip-0108-treasury-withdrawal.jsonld", "cips/cip-0108-no-confidence.jsonld",
		"cips/cip-0119-drep.jsonld", "cips/cip-0136-parameter-change-abstain.jsonld", "cips/cip-0169-parameter-change.jsonld", "anchors/incorrect-author-example.json"} {
		f.Add(read(f, n))
	}
	f.Add(signed(f, cip108ctx, `{"title":"T","references":[{"label":"l"},{"label":"l"}]}`))
}

// FuzzVerifyAnchor: any bytes give a verdict, and "verified" is said only of a
// document with authors that are all valid and of a body that is all covered.
//
// spec: SPO-Xanchor-SEC-520, SPO-Xanchor-SEC-521, SPO-Xanchor-SEC-522, SPO-Xanchor-SEC-524
func FuzzVerifyAnchor(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, doc []byte) {
		v := Verifier{}.VerifyAnchor(doc)
		if v.Status != governanceport.AnchorVerified {
			if v.Reason == "" || v.Title != "" {
				t.Fatalf("not verified, without a reason or with a title: %+v", v)
			}
			return
		}
		if len(v.Authors) == 0 || len(v.Authors) > MaxAuthors || len(v.NotCovered) != 0 {
			t.Fatalf("verified: %+v", v)
		}
		for _, a := range v.Authors {
			if !a.Valid || len(a.Key) != 64 {
				t.Fatalf("verified with %+v", a)
			}
		}
	})
}

// FuzzCanonicalBody: the canonical text of a body is well-formed, one statement a
// line in order, and does not depend on the order of the body's fields.
//
// spec: SPO-Xanchor-INV-526, SPO-Xanchor-SEC-521
func FuzzCanonicalBody(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, doc []byte) {
		v, err := parse(doc)
		if err != nil || v.kind != kObject {
			return
		}
		hash, text, _, err := bodyHash(v.obj)
		if err != nil {
			return
		}
		if !utf8.ValidString(text) || !strings.HasSuffix(text, " .\n") {
			t.Fatalf("not N-Quads: %q", text)
		}
		last := ""
		for _, l := range strings.SplitAfter(strings.TrimSuffix(text, "\n"), "\n") {
			if l = strings.TrimSuffix(l, "\n"); !strings.HasPrefix(l, "_:c14n") || !strings.HasSuffix(l, " .") {
				t.Fatalf("a line is not a statement of a blank node: %q", l)
			}
			if last != "" && less16(last+"\n", l+"\n") >= 0 {
				t.Fatalf("not in order: %q then %q", last, l)
			}
			last = l
		}
		reverse(v)
		again, _, _, err := bodyHash(v.obj)
		if err != nil || again != hash {
			t.Fatalf("the order of the fields changes the hash (%v)", err)
		}
	})
}

func reverse(v value) {
	for _, e := range v.arr {
		reverse(e)
	}
	if v.kind != kObject {
		return
	}
	k := v.obj.keys
	for i, j := 0, len(k)-1; i < j; i, j = i+1, j-1 {
		k[i], k[j] = k[j], k[i]
	}
	for _, key := range k {
		reverse(v.obj.m[key])
	}
}

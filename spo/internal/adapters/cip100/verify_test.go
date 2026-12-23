package cip100

import (
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"

	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func canonicalOf(t testing.TB, doc []byte) (hash, text string, gaps []string) {
	t.Helper()
	v, err := parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	h, text, gaps, err := bodyHash(v.obj)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h[:]), text, gaps
}

// The canonical body and its hash are those the CIPs publish.
//
// spec: SPO-Xanchor-INV-526
func TestCanonicalBodiesOfTheCIPVectors(t *testing.T) {
	for _, c := range []struct{ doc, nq, hash string }{
		{"cip-0100-example.json", "cip-0100-example.body.nq", "6d17e71c5793ed5945f58bf48e13bb1b3543187ab9c2afbd280a21afb4a90d35"},
		{"cip-0108-no-confidence.jsonld", "cip-0108-no-confidence.body.nq", "4a7ecc544559df67ece3f7f90f76c4e3e7e329a274c79a06dcfbf28351db600e"},
		{"cip-0108-treasury-withdrawal.jsonld", "cip-0108-treasury-withdrawal.body.nq", "68d6fe27087457acf0164e65414238c43573192c99f30341926d1524924d71ca"},
		{"cip-0136-parameter-change-abstain.jsonld", "", "f1a20900160c3516d9cfb9b6db2d75d8f06bc167b751d285dc8532e45ce29eaf"},
		{"cip-0136-treasury-withdrawal-unconstitutional.jsonld", "", "7b2c08cafbdf7b524035c1f7face3af9f0370d2df4d5c841ebb83b4e5a843e64"},
	} {
		hash, text, _ := canonicalOf(t, read(t, "cips/"+c.doc))
		if hash != c.hash {
			t.Errorf("%s: hash %s, the CIP says %s", c.doc, hash, c.hash)
		}
		if c.nq != "" && text != string(read(t, "cips/"+c.nq)) {
			t.Errorf("%s: the canonical text differs from %s:\n%s", c.doc, c.nq, text)
		}
	}
}

// Documents other people signed with other tools.
//
// spec: SPO-Xanchor-SEC-520, SPO-Xanchor-SEC-521, SPO-Xanchor-EXT-525
func TestVerifyRealDocuments(t *testing.T) {
	for _, c := range []struct {
		doc     string
		status  governanceport.AnchorStatus
		authors string // v: verifies, x: does not
		alg     string
		gap     string
	}{
		{"cips/cip-0108-no-confidence.jsonld", governanceport.AnchorVerified, "v", "CIP-0008", ""},
		{"cips/cip-0108-treasury-withdrawal.jsonld", governanceport.AnchorVerified, "v", "ed25519", ""},
		{"cips/cip-0136-parameter-change-abstain.jsonld", governanceport.AnchorVerified, "v", "CIP-0008", ""},
		{"cips/cip-0169-vote.jsonld", governanceport.AnchorVerified, "v", "ed25519", ""},
		{"cips/cip-0169-treasury-withdrawal.jsonld", governanceport.AnchorVerified, "vv", "ed25519", ""},
		{"cips/cip-0169-parameter-change.jsonld", governanceport.AnchorVerified, "v", "ed25519", ""},
		{"anchors/2024-11-19-hard-fork-info.jsonld", governanceport.AnchorVerified, "v", "ed25519", ""},
		{"anchors/2025-09-03-snek-budget.jsonld", governanceport.AnchorVerified, "vv", "", ""},
		{"anchors/incorrect-author-example.json", governanceport.AnchorNotVerified, "x", "ed25519", ""},
		// The examples of the CIPs that cardano-signer refuses too: the signature
		// is right, and it leaves the type of a reference out.
		{"cips/cip-0100-example.json", governanceport.AnchorNotVerified, "v", "ed25519", `body.references.@type: the context does not define the type "Other"`},
		{"cips/cip-0136-treasury-withdrawal-unconstitutional.jsonld", governanceport.AnchorNotVerified, "v", "ed25519", `"relevantArticles"`},
		{"cips/cip-0119-drep.jsonld", governanceport.AnchorUnsigned, "", "", ""},
	} {
		v := Verifier{}.VerifyAnchor(read(t, c.doc))
		got := ""
		for _, a := range v.Authors {
			switch {
			case a.Valid && a.Reason == "" && a.Key != "":
				got += "v"
			case !a.Valid && a.Reason != "":
				got += "x"
			default:
				got += "?"
			}
			if c.alg != "" && a.Algorithm != c.alg {
				t.Errorf("%s: algorithm %s", c.doc, a.Algorithm)
			}
		}
		if v.Status != c.status || got != c.authors || (v.Reason == "") != (v.Status == governanceport.AnchorVerified) {
			t.Errorf("%s: status %d, authors %q, reason %q; want %d %q", c.doc, v.Status, got, v.Reason, c.status, c.authors)
		}
		if gaps := strings.Join(v.NotCovered, "\n"); (c.gap == "") != (gaps == "") || !strings.Contains(gaps, c.gap) {
			t.Errorf("%s: not covered %q", c.doc, gaps)
		}
		if v.Status != governanceport.AnchorVerified && v.Title != "" {
			t.Errorf("%s: a title without a verified document: %q", c.doc, v.Title)
		}
	}
	if v := (Verifier{}).VerifyAnchor(read(t, "cips/cip-0108-treasury-withdrawal.jsonld")); v.Title != "Buy Ryan a island" || v.Authors[0].Name != "Ryan Williams" {
		t.Errorf("title %q, authors %+v", v.Title, v.Authors)
	}
}

// Any change of the signed text ends the verification; a change of the unsigned
// name does not, which is why the name is shown as a claim.
//
// spec: SPO-Xanchor-SEC-520, SPO-Xanchor-SEC-523
func TestAChangedDocumentDoesNotVerify(t *testing.T) {
	doc := string(read(t, "anchors/2025-09-03-snek-budget.jsonld"))
	var j struct {
		Body    map[string]any `json:"body"`
		Authors []struct {
			Name    string `json:"name"`
			Witness struct{ PublicKey, Signature string }
		} `json:"authors"`
	}
	if err := json.Unmarshal([]byte(doc), &j); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"title", "abstract", "motivation", "rationale"} {
		text := j.Body[field].(string)[:12]
		if strings.Count(doc, `"`+field+`": "`+text) != 1 {
			t.Fatalf("%s is not found once", field)
		}
		v := Verifier{}.VerifyAnchor([]byte(strings.Replace(doc, `"`+field+`": "`+text, `"`+field+`": "X`+text, 1)))
		if v.Status != governanceport.AnchorNotVerified || v.Authors[0].Valid || v.Authors[1].Valid || v.Title != "" {
			t.Errorf("%s changed: %+v", field, v)
		}
	}
	flip := func(s string) string { // the last digit
		c := "0"
		if strings.HasSuffix(s, "0") {
			c = "1"
		}
		return s[:len(s)-1] + c
	}
	for i, a := range j.Authors {
		for _, s := range []string{a.Witness.PublicKey, a.Witness.Signature} {
			v := Verifier{}.VerifyAnchor([]byte(strings.Replace(doc, s, flip(s), 1)))
			if v.Status != governanceport.AnchorNotVerified || v.Authors[i].Valid || !v.Authors[1-i].Valid || !strings.Contains(v.Reason, "1 of 2") {
				t.Errorf("author %d: %+v", i, v)
			}
		}
	}
	v := Verifier{}.VerifyAnchor([]byte(strings.Replace(doc, `"name": "`+j.Authors[0].Name, `"name": "Charles`, 1)))
	if v.Status != governanceport.AnchorVerified || !strings.HasPrefix(v.Authors[0].Name, "Charles") {
		t.Errorf("another name: %+v", v)
	}
}

// ---- documents made and signed here ----------------------------------------------------

const cip108ctx = `{"@language":"en","CIP100":"https://github.com/cardano-foundation/CIPs/blob/master/CIP-0100/README.md#",
"CIP108":"https://github.com/cardano-foundation/CIPs/blob/master/CIP-0108/README.md#","hashAlgorithm":"CIP100:hashAlgorithm",
"body":{"@id":"CIP108:body","@context":{"title":"CIP108:title","abstract":"CIP108:abstract",
"references":{"@id":"CIP108:references","@container":"@set","@context":{"Other":"CIP100:OtherReference","label":"CIP100:reference-label","uri":"CIP100:reference-uri"}}}}}`

// signed makes a document and signs it with the canonicaliser under test, so it
// shows only what the verifier makes of a right signature.
func signed(t testing.TB, ctx, body string) []byte {
	t.Helper()
	v, err := parse([]byte(`{"@context":` + ctx + `,"body":` + body + `}`))
	if err != nil {
		t.Fatal(err)
	}
	h, _, _, err := bodyHash(v.obj)
	if err != nil {
		t.Fatal(err)
	}
	return document(ctx, body, witness("Ann", 1, h))
}

func witness(name string, seed byte, h [32]byte) string {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
	b, _ := json.Marshal(map[string]any{"name": name, "witness": map[string]string{"witnessAlgorithm": "ed25519",
		"publicKey": hex.EncodeToString(key.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(ed25519.Sign(key, h[:]))}})
	return string(b)
}

func document(ctx, body string, authors ...string) []byte {
	return []byte(`{"@context":` + ctx + `,"hashAlgorithm":"blake2b-256","body":` + body + `,"authors":[` + strings.Join(authors, ",") + `]}`)
}

// A right signature does not make a document verified when it leaves out a part
// that a reader sees.
//
// spec: SPO-Xanchor-SEC-522
func TestPartsNoSignatureCovers(t *testing.T) {
	if v := (Verifier{}).VerifyAnchor(signed(t, cip108ctx, `{"title":"T","abstract":"A"}`)); v.Status != governanceport.AnchorVerified || v.Title != "T" {
		t.Fatalf("%+v", v)
	}
	for _, c := range []struct{ name, ctx, body, want string }{
		{"a field the context does not define", cip108ctx, `{"title":"T","amount":"9"}`, "body.amount: the context does not define it"},
		{"a field in a reference", cip108ctx, `{"title":"T","references":[{"@type":"Other","label":"l","more":"x"}]}`, "body.references.more"},
		{"a type", cip108ctx, `{"title":"T","references":[{"@type":"Odd","label":"l"}]}`, `the type "Odd"`},
		{"a null", cip108ctx, `{"title":"T","abstract":null}`, "body.abstract: it is null"},
		{"a term mapped to nothing", strings.Replace(cip108ctx, `"abstract":"CIP108:abstract"`, `"abstract":null`, 1), `{"title":"T","abstract":"A"}`, "body.abstract"},
	} {
		v := Verifier{}.VerifyAnchor(signed(t, c.ctx, c.body))
		if v.Status != governanceport.AnchorNotVerified || !v.Authors[0].Valid || !strings.Contains(strings.Join(v.NotCovered, "\n"), c.want) || v.Title != "" {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	many := `{"title":"T"`
	for _, r := range "abcdefghijklmnopqrstuvwxyz" {
		many += `,"x` + string(r) + `":1`
	}
	if v := (Verifier{}).VerifyAnchor(signed(t, cip108ctx, many+`}`)); len(v.NotCovered) != maxGaps+1 || v.NotCovered[maxGaps] != "and more" {
		t.Errorf("%d gaps: %v", len(v.NotCovered), v.NotCovered)
	}
}

// The context is not signed. A server can exchange the names of two fields in it
// and in the body: the signed statements, and so the signature, stay the same.
//
// spec: SPO-Xanchor-SEC-523
func TestFieldsRenamedInTheContextDoNotVerify(t *testing.T) {
	good := string(signed(t, cip108ctx, `{"title":"Fund the well","abstract":"Do not fund the well"}`))
	bad := strings.NewReplacer(`"title":"CIP108:title"`, `"abstract":"CIP108:title"`, `"abstract":"CIP108:abstract"`, `"title":"CIP108:abstract"`,
		`"title":"Fund the well"`, `"abstract":"Fund the well"`, `"abstract":"Do not`, `"title":"Do not`).Replace(good)
	v := Verifier{}.VerifyAnchor([]byte(bad))
	if !v.Authors[0].Valid {
		t.Fatal("the exchange changed the signed text: this test shows nothing")
	}
	if v.Status != governanceport.AnchorNotVerified || v.Title != "" || !strings.Contains(strings.Join(v.NotCovered, "\n"), "body.title: the context makes it stand for") {
		t.Errorf("%+v", v)
	}
}

// An IRI with a quote, a bracket or a line end could write further lines into the
// canonical text and so rebuild what an author signed from another document.
//
// spec: SPO-Xanchor-SEC-521
func TestAnIRICannotForgeStatements(t *testing.T) {
	text := `_:c14n0 <https://x.org/#body> _:c14n1 .
_:c14n1 <https://x.org/#title> "Yes" .
`
	auth := witness("Ann", 1, blake2b.Sum256([]byte(text)))
	honest := document(`{"body":{"@id":"https://x.org/#body","@context":{"title":"https://x.org/#title"}}}`, `{"title":"Yes"}`, auth)
	if v := (Verifier{}).VerifyAnchor(honest); v.Status != governanceport.AnchorVerified {
		t.Fatalf("%+v", v)
	}
	forged := document(`{"body":{"@id":"https://x.org/#body> _:c14n1 .\n_:c14n1 <https://x.org/#title","@container":"@set","@context":{"note":"https://x.org/#note"}}}`, `{"note":"Yes"}`, auth)
	if v := (Verifier{}).VerifyAnchor(forged); v.Status != governanceport.AnchorNotVerified || len(v.Authors) != 1 || v.Authors[0].Valid || !strings.Contains(v.Reason, "not allowed") {
		t.Errorf("%+v", v)
	}
	for _, iri := range []string{"https://x.org/a b", "https://x.org/a>b", "https://x.org/a\\\"b", "https://x.org/a\\\\b", "https://x.org/\\u0085", "_:b0", "title"} {
		ctx := `{"body":{"@id":"https://x.org/#body","@context":{"title":"` + iri + `"}}}`
		if v := (Verifier{}).VerifyAnchor(document(ctx, `{"title":"Yes"}`, auth)); v.Status != governanceport.AnchorNotVerified || v.Authors[0].Valid {
			t.Errorf("%s: %+v", iri, v)
		}
	}
}

// What spo does not know is refused, never guessed.
//
// spec: SPO-Xanchor-SEC-521, SPO-Xanchor-SEC-524
func TestRefusedDocuments(t *testing.T) {
	deep := strings.Repeat(`{"a":`, MaxDepth+1) + `1` + strings.Repeat(`}`, MaxDepth+1)
	ok := witness("Ann", 1, [32]byte{})
	term := func(def string) string {
		return `{"body":{"@id":"https://x.org/#body","@context":{"p":` + def + `,"Other":{"@id":"https://x.org/#O","@context":{}}}}}`
	}
	for _, c := range []struct{ name, doc, want string }{
		{"empty", ``, "not JSON"},
		{"two values", `{} {}`, "not one JSON value"},
		{"a list", `[]`, "not a JSON object"},
		{"not UTF-8", "{\"a\":\"\xff\"}", "UTF-8"},
		{"a key twice", `{"body":{"title":"a","title":"b"}}`, "twice"},
		{"deep", deep, "deeper"},
		{"large", `"` + strings.Repeat("x", MaxDocument) + `"`, "larger"},
		{"no body", `{"authors":[]}`, "no body"},
		{"body is text", string(document(cip108ctx, `"x"`, ok)), "no body"},
		{"authors is an object", `{"body":{},"authors":{}}`, "not a list"},
		{"too many authors", string(document(cip108ctx, `{"title":"x"}`, strings.Split(strings.Repeat(ok+"\n", MaxAuthors+1), "\n")[:MaxAuthors+1]...)), "more than 64 authors"},
		{"another hash", strings.Replace(string(signed(t, cip108ctx, `{"title":"x"}`)), "blake2b-256", "sha256", 1), "hashAlgorithm"},
		{"a linked context", string(document(`"https://example.org/ctx.jsonld"`, `{"title":"x"}`, ok)), "never downloads"},
		{"an unknown CIP context", string(document(`"`+contextBases[0]+`CIP-0100/other.jsonld"`, `{"title":"x"}`, ok)), "never downloads"},
		{"a linked context inside", string(document(term(`{"@id":"https://x.org/#p","@context":"`+contextBases[0]+`CIP-0100/cip-0100.common.jsonld"}`), `{"p":{}}`, ok)), "never downloads"},
		{"@import", string(document(`{"@import":"https://example.org/x"}`, `{"title":"x"}`, ok)), "@import"},
		{"@base", string(document(`{"@base":"https://example.org/x"}`, `{"title":"x"}`, ok)), "@base"},
		{"a null context", string(document(`null`, `{"title":"x"}`, ok)), "not an object"},
		{"no contexts", string(document(`[]`, `{"title":"x"}`, ok)), "empty context"},
		{"many contexts", string(document(`[`+strings.Repeat(`{},`, 99)+`{}]`, `{"title":"x"}`, ok)), "too many"},
		{"a term defined by itself", string(document(term(`"q:x"`)[:len(term(`"q:x"`))-3]+`,"q":"p:x"}}}`, `{"p":"x"}`, ok)), "by itself"},
		{"nothing defines the body", string(document(`{"title":"https://x.org/#t"}`, `{"title":"x"}`, ok)), "does not define the body"},
		{"@id in the body", string(document(cip108ctx, `{"@id":"https://x.org","title":"x"}`, ok)), "@id"},
		{"@value in the body", string(document(cip108ctx, `{"title":{"@value":"x"}}`, ok)), "@value"},
		{"@context in the body", string(document(cip108ctx, `{"@context":{},"title":"x"}`, ok)), "@context"},
		{"a type that is no text", string(document(cip108ctx, `{"@type":1}`, ok)), "not a string"},
		{"a type with a context", string(document(term(`"https://x.org/#p"`), `{"@type":"Other"}`, ok)), "own context"},
		{"a keyword alias", string(document(term(`"@id"`), `{"p":"x"}`, ok)), "another name"},
		{"an IRI value", string(document(term(`{"@id":"https://x.org/#p","@type":"@id"}`), `{"p":"x"}`, ok)), "@type"},
		{"a language map", string(document(term(`{"@id":"https://x.org/#p","@container":"@language"}`), `{"p":{"en":"x"}}`, ok)), "@container"},
		{"@reverse", string(document(term(`{"@reverse":"https://x.org/#p"}`), `{"p":"x"}`, ok)), "no IRI"},
		{"a list in a list", string(document(term(`{"@id":"https://x.org/#p","@container":"@list"}`), `{"p":[["x"]]}`, ok)), "list in a list"},
		{"a large number", string(document(term(`"https://x.org/#p"`), `{"p":9007199254740993}`, ok)), "too large"},
		{"a halfway number", string(document(term(`"https://x.org/#p"`), `{"p":5.9604644775390625e-8}`, ok)), "the same by every tool"},
	} {
		v := Verifier{}.VerifyAnchor([]byte(c.doc))
		if v.Status != governanceport.AnchorNotVerified || !strings.Contains(v.Reason, c.want) || v.Title != "" {
			t.Errorf("%s: %+v", c.name, v)
		}
		for _, a := range v.Authors {
			if a.Valid || a.Reason == "" {
				t.Errorf("%s: author %+v", c.name, a)
			}
		}
	}
}

// Each kind of entry that cannot be checked is named, and one bad entry is enough.
//
// spec: SPO-Xanchor-SEC-520, SPO-Xanchor-EXT-525
func TestAuthorEntries(t *testing.T) {
	body := `{"title":"T"}`
	v, _ := parse([]byte(`{"@context":` + cip108ctx + `,"body":` + body + `}`))
	h, _, _, err := bodyHash(v.obj)
	if err != nil {
		t.Fatal(err)
	}
	good := witness("Ann", 1, h)
	for _, c := range []struct{ entry, want string }{
		{witness("Ann again", 1, h), "same key"},
		{witness("Bob", 2, [32]byte{}), "does not verify"},
		{`"Bob"`, "not an object"},
		{`{"name":"Bob"}`, "no signature"},
		{`{"name":7}`, "not text"},
		{`{"name":"Bob","witness":{}}`, "no algorithm"},
		{strings.Replace(witness("Bob", 2, h), "ed25519", "rsa", 1), "not one spo can check"},
		{strings.Replace(witness("Bob", 2, h), "ed25519", "CIP-0008", 1), "wallet signature"},
		{strings.Replace(witness("Bob", 2, h), `"publicKey":"`, `"publicKey":"00`, 1), "64 hexadecimal"},
		{strings.Replace(witness("Bob", 2, h), `"signature":"`, `"signature":"zz`, 1), "not hexadecimal"},
	} {
		v := Verifier{}.VerifyAnchor(document(cip108ctx, body, good, c.entry))
		if v.Status != governanceport.AnchorNotVerified || len(v.Authors) != 2 || !v.Authors[0].Valid || v.Authors[1].Valid || !strings.Contains(v.Authors[1].Reason, c.want) {
			t.Errorf("%s: %+v", c.want, v)
		}
	}
	if v := (Verifier{}).VerifyAnchor(document(cip108ctx, body, good, witness("Bob", 2, h))); v.Status != governanceport.AnchorVerified {
		t.Errorf("two authors: %+v", v)
	}
	// A name is optional in CIP-100.
	if v := (Verifier{}).VerifyAnchor(document(cip108ctx, body, strings.Replace(good, `"name":"Ann",`, "", 1))); v.Status != governanceport.AnchorVerified || v.Authors[0].Name != "" {
		t.Errorf("no name: %+v", v)
	}
}

// A link to a CIP context is read from the built-in copy, and every copy is the
// pinned one. A document without a context has the one of CIP-100.
//
// spec: SPO-Xanchor-SEC-524
func TestBuiltInContexts(t *testing.T) {
	for name := range builtin {
		for _, base := range contextBases {
			if _, err := builtinContext(base + name); err != nil {
				t.Error(err)
			}
		}
	}
	inline := read(t, "cips/cip-0108-no-confidence.jsonld")
	v, _ := parse(inline)
	want, _, _ := canonicalOf(t, inline)
	// The inline context of the example adds the language en-us to the published one.
	v.obj.m["@context"] = value{kind: kArray, arr: []value{{kind: kString, str: contextBases[1] + "CIP-0108/cip-0108.common.jsonld"},
		{kind: kObject, obj: &object{keys: []string{"@language"}, at: []string{"@language"}, m: map[string]value{"@language": {kind: kString, str: "en-US"}}}}}}
	h, _, _, err := bodyHash(v.obj)
	if err != nil || hex.EncodeToString(h[:]) != want {
		t.Errorf("%x %v, want %s", h, err, want)
	}
	if v := (Verifier{}).VerifyAnchor(signed(t, `"`+contextBases[0]+`CIP-0100/cip-0100.common.jsonld"`, `{"comment":"c"}`)); v.Status != governanceport.AnchorVerified {
		t.Errorf("%+v", v)
	}
	plain := strings.Replace(string(signed(t, `"`+contextBases[0]+`CIP-0100/cip-0100.common.jsonld"`, `{"comment":"c"}`)), `"@context":"`+contextBases[0]+`CIP-0100/cip-0100.common.jsonld",`, "", 1)
	if v := (Verifier{}).VerifyAnchor([]byte(plain)); v.Status != governanceport.AnchorVerified || strings.Contains(plain, "@context") {
		t.Errorf("no context: %+v", v)
	}
}

// Documents made to cost much are answered quickly.
//
// spec: SPO-Xanchor-SEC-524
func TestHostileDocumentsAreCheap(t *testing.T) {
	alike := func(outer, inner int) string {
		in := strings.Repeat(`{"uri":"u"},`, inner) + `{"uri":"u"}`
		return `{"references":[` + strings.Repeat(`{"label":{"x":[`+in+`]}},`, outer) + `{"label":"l"}]}`
	}
	ctx := strings.Replace(cip108ctx, `"label":"CIP100:reference-label"`, `"label":"CIP100:reference-label","x":"https://x.org/#x"`, 1)
	auth := witness("Ann", 1, [32]byte{})
	var terms, uses strings.Builder
	for i := range 4000 {
		n := "t" + strings.Repeat("a", i%50) + string(rune('a'+i%26)) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
		terms.WriteString(`,"` + n + `":{"@id":"https://x.org/#` + n + `","@context":{"@language":"en"}}`)
		uses.WriteString(`,"` + n + `":[{},{"` + n + `":{}}]`)
	}
	for _, c := range []struct{ name, ctx, body, want string }{
		{"many alike in one place", ctx, alike(0, 1)[:15] + strings.Repeat(`{"label":"l"},`, 3000) + `{"label":"l"}]}`, "do not verify"},
		{"permutations", ctx, alike(2, 12), errWork.Error()},
		{"many groups alike", ctx, alike(400, 40), errWork.Error()},
		{"a long list of equal values", strings.Replace(ctx, `"label":"CIP100:reference-label"`, `"label":{"@id":"CIP100:reference-label","@container":"@list"}`, 1),
			`{"references":[{"label":["l"` + strings.Repeat(`,"l"`, 16000) + `]}]}`, errWork.Error()},
		{"many statements", ctx, `{"references":[` + strings.Repeat(`{},`, maxQuads+10) + `{}]}`, "statements"},
		{"many scopes", strings.Replace(ctx, `"@language":"en"`, `"@language":"en"`+terms.String(), 1), `{"title":"x"` + uses.String() + `}`, ""},
	} {
		doc := document(c.ctx, c.body, auth)
		if len(doc) > MaxDocument {
			t.Fatalf("%s: the document is too large to test the bound", c.name)
		}
		start := time.Now()
		v := Verifier{}.VerifyAnchor(doc)
		if v.Status != governanceport.AnchorNotVerified || !strings.Contains(v.Reason, c.want) {
			t.Errorf("%s: %s", c.name, v.Reason)
		}
		took := time.Since(start)
		t.Logf("%s: %d bytes, %s: %s", c.name, len(doc), took, v.Reason)
		if took > 20*time.Second { // a loaded machine; it is well under a second alone
			t.Errorf("%s took %s", c.name, took)
		}
	}
}

// A parameter update can carry three cost models of some 350 numbers, each a
// list: a real document must stay well inside the bound that stops crafted ones.
//
// spec: SPO-Xanchor-SEC-524
func TestThreeCostModelsFitTheBound(t *testing.T) {
	list := `["100788"`
	for i := range 57 { // small numbers that repeat, and between them one that does not
		list += fmt.Sprintf(`,"420","1","1","1000","%d","0","1"`, 50000+i)
	}
	list += `]`
	term := func(n string) string { return `"` + n + `":{"@id":"https://x.org/#` + n + `","@container":"@list"}` }
	ctx := `{"body":{"@id":"https://x.org/#body","@context":{` + term("v1") + `,` + term("v2") + `,` + term("v3") + `}}}`
	v, err := parse(signed(t, ctx, `{"v1":`+list+`,"v2":`+list+`,"v3":`+list+`}`))
	if err != nil {
		t.Fatal(err)
	}
	s, err := rootScope(v.obj)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := v.obj.get("body")
	x, err := expandBody(s, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, work, err := canonicalise(x.quads); err != nil || work > maxWork/2 {
		t.Errorf("%d of %d units of work, %v", work, maxWork, err)
	} else {
		t.Logf("%d units of work", work)
	}
}

func TestNumbers(t *testing.T) {
	for in, want := range map[string]string{
		"0": "0", "-0": "0", "1.0": "1", "1e3": "1000", "9007199254740991": "9007199254740991", "20000000000000000": "20000000000000000", "-12": "-12",
		"1.5": "1.5E0", "0.0577": "5.77E-2", "-123456.789": "-1.23456789E5", "1e-7": "1.0E-7", "0.1": "1.0E-1",
	} {
		if got, _, err := number(in); err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"9007199254740993", "1e16", "1000000000000000000000", "1e-400000000x", "1e999", "5.9604644775390625e-8"} {
		if got, _, err := number(in); err == nil {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// ---- the corpus --------------------------------------------------------------------------

// Every signed document of two repositories has the canonical hash that the
// libraries of cardano-signer give it, and the same signatures verify. The
// documents are not copied here: see testdata/README.md.
//
// spec: SPO-Xanchor-INV-526
func TestCorpus(t *testing.T) {
	dir := os.Getenv("SPO_CIP100_CORPUS")
	if dir == "" {
		t.Skip("SPO_CIP100_CORPUS does not name the directory with the two repositories (testdata/README.md)")
	}
	var list []struct {
		Path, Canonical, Signatures string
		Covered                     bool
	}
	if err := json.Unmarshal(read(t, "corpus.json"), &list); err != nil {
		t.Fatal(err)
	}
	verified, wallet, remote, most := 0, 0, 0, 0
	heaviest := ""
	for _, c := range list {
		doc, err := os.ReadFile(filepath.Join(dir, c.Path))
		if err != nil {
			t.Fatal(err)
		}
		v, err := parse(doc)
		if err != nil {
			t.Fatalf("%s: %v", c.Path, err)
		}
		s, err := rootScope(v.obj)
		if err != nil {
			if ctx, _ := v.obj.get("@context"); ctx.kind == kString {
				remote++
				continue
			}
			t.Fatalf("%s: %v", c.Path, err)
		}
		body, _ := v.obj.get("body")
		x, err := expandBody(s, body)
		if err != nil {
			t.Errorf("%s: %v", c.Path, err)
			continue
		}
		text, work, err := canonicalise(x.quads)
		if err != nil {
			t.Errorf("%s: %v", c.Path, err)
		}
		if work > most {
			most, heaviest = work, c.Path
		}
		if h := blake2b.Sum256([]byte(text)); hex.EncodeToString(h[:]) != c.Canonical {
			t.Errorf("%s: another canonical text", c.Path)
		}
		if (len(x.gaps) == 0) != c.Covered {
			t.Errorf("%s: not covered %v, jsonld.js says covered %v", c.Path, x.gaps, c.Covered)
		}
		if c.Signatures == "" {
			continue
		}
		vd := Verifier{}.VerifyAnchor(doc)
		for i, s := range strings.Split(c.Signatures, ",") {
			a := vd.Authors[i]
			switch s {
			case "CIP-0008":
				wallet++
				if !a.Valid {
					t.Errorf("%s: %s: %s", c.Path, a.Name, a.Reason)
				}
			default:
				if a.Valid != (s == "ok") {
					t.Errorf("%s: %s: valid %v, want %s", c.Path, a.Name, a.Valid, s)
				}
			}
		}
		if vd.Status == governanceport.AnchorVerified {
			verified++
		}
	}
	t.Logf("%d documents: %d verified, %d wallet signatures, %d with a linked context that is not built in; at most %d of %d units of work (%s)",
		len(list), verified, wallet, remote, most, maxWork, heaviest)
}

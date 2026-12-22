package cip100

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	rdfNS      = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
	xsdBoolean = "http://www.w3.org/2001/XMLSchema#boolean"
	xsdInteger = "http://www.w3.org/2001/XMLSchema#integer"
	xsdDouble  = "http://www.w3.org/2001/XMLSchema#double"
)

// maxQuads bounds the statements a document may expand to.
const maxQuads = 50_000

// maxGaps bounds the list of parts the signature does not cover.
const maxGaps = 20

// fieldNames are the names the CIPs give to the fields people read. The context
// travels unsigned beside the signed text, so whoever serves a document can
// rename fields without touching a signature: "title" can be mapped to the
// abstract's IRI and the two texts exchanged. A field with one of these names
// must therefore be mapped to an IRI that says the same name.
var fieldNames = map[string]bool{
	// CIP-100
	"references": true, "comment": true, "externalUpdates": true, "label": true, "uri": true,
	// CIP-108
	"title": true, "abstract": true, "motivation": true, "rationale": true, "referenceHash": true, "hashDigest": true, "hashAlgorithm": true,
	// CIP-119
	"paymentAddress": true, "givenName": true, "image": true, "objectives": true, "motivations": true, "qualifications": true, "doNotList": true,
	// CIP-136
	"summary": true, "rationaleStatement": true, "precedentDiscussion": true, "counterargumentDiscussion": true, "conclusion": true,
	"internalVote": true, "constitutional": true, "unconstitutional": true, "abstain": true, "didNotVote": true, "againstVote": true,
}

// saysName reports whether an IRI ends in the name, or in one of the two
// qualified forms of CIP-100 (reference-label, update-title).
func saysName(iri, name string) bool {
	tail := iri[strings.LastIndexAny(iri, "#/")+1:]
	return tail == name || tail == "reference-"+name || tail == "update-"+name
}

// expander turns the body of a document into RDF statements with the meaning
// JSON-LD 1.1 gives them (and jsonld.js 8.3.3, the library of cardano-signer,
// implements). It knows the part of JSON-LD that governance documents use and
// refuses the rest.
type expander struct {
	quads []quad
	seen  map[string]bool
	nodes int
	// gaps are the parts of the body no signature covers.
	gaps   []string
	gapped map[string]bool
}

func (x *expander) gap(path, why string) {
	g := path + ": " + why
	if x.gapped[g] || len(x.gaps) > maxGaps {
		return
	}
	x.gapped[g] = true
	if len(x.gaps) == maxGaps {
		g = "and more"
	}
	x.gaps = append(x.gaps, g)
}

func (x *expander) blank() node {
	x.nodes++
	return node{kind: blankNode, value: "b" + strconv.Itoa(x.nodes)}
}

func (x *expander) add(s node, p string, o node) error {
	q := quad{s: s, p: p, o: o}
	if o.kind != blankNode { // a new blank node is never a repeat
		k := q.text(nil)
		if x.seen[k] {
			return nil
		}
		x.seen[k] = true
	}
	if len(x.quads) >= maxQuads {
		return fmt.Errorf("the body has more than %d statements", maxQuads)
	}
	x.quads = append(x.quads, q)
	return nil
}

// expandBody is the dataset of {"@context": ctx, "body": body}: what the CIPs
// call the canonicalised body, before it is canonicalised.
func expandBody(s *scope, body value) (*expander, error) {
	x := &expander{seen: map[string]bool{}, gapped: map[string]bool{}}
	if body.kind != kObject {
		return nil, errors.New("the body is not an object")
	}
	doc := &object{keys: []string{"body"}, m: map[string]value{"body": body}}
	if _, err := x.object(s, doc, "", false); err != nil {
		return nil, err
	}
	if len(x.quads) == 0 {
		return nil, errors.New("the context does not define the body, so nothing of it can be signed")
	}
	return x, nil
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + clip(key)
}

// object expands one node object. free is true below onChain (CIP-169), whose
// field names follow the ledger and not the fixed names above.
func (x *expander) object(s *scope, o *object, path string, free bool) (node, error) {
	n := x.blank()
	for _, key := range o.keys {
		v := o.m[key]
		at := join(path, key)
		if key == "@type" {
			if err := x.types(s, n, v, at); err != nil {
				return node{}, err
			}
			continue
		}
		iri, err := s.expand(key)
		if err != nil {
			return node{}, fmt.Errorf("%s: %w", at, err)
		}
		if !strings.Contains(iri, ":") {
			x.gap(at, "the context does not define it")
			continue
		}
		if err := checkIRI(iri); err != nil {
			return node{}, fmt.Errorf("%s: %w", at, err)
		}
		if !free && fieldNames[key] && !saysName(iri, key) {
			x.gap(at, "the context makes it stand for "+clip(iri)+", so the signed text is of another field")
		}
		def, err := s.lookup(key)
		if err != nil {
			return node{}, err
		}
		in, err := s.within(key)
		if err != nil {
			return node{}, fmt.Errorf("%s: %w", at, err)
		}
		vals, err := x.values(in, key, v, at, free || key == "onChain")
		if err != nil {
			return node{}, err
		}
		list := def != nil && def.list
		if inner, err := in.lookup(key); err != nil || (inner != nil && inner.list) != list {
			return node{}, fmt.Errorf("%s: its own context changes how the list is read, which is not supported", at)
		}
		if list {
			head, err := x.list(vals)
			if err != nil {
				return node{}, err
			}
			vals = []node{head}
		}
		for _, val := range vals {
			if err := x.add(n, iri, val); err != nil {
				return node{}, err
			}
		}
	}
	return n, nil
}

func (x *expander) types(s *scope, n node, v value, at string) error {
	all := []value{v}
	if v.kind == kArray {
		all = v.arr
	}
	for _, t := range all {
		if t.kind != kString {
			return fmt.Errorf("%s: a type is not a string", at)
		}
		def, err := s.lookup(t.str)
		if err != nil {
			return err
		}
		if def != nil && def.ctx != nil {
			return fmt.Errorf("%s: a type with its own context is not supported", at)
		}
		iri, err := s.expand(t.str)
		if err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if !strings.Contains(iri, ":") {
			x.gap(at, fmt.Sprintf("the context does not define the type %q", clip(t.str)))
			continue
		}
		if err := checkIRI(iri); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if err := x.add(n, rdfNS+"type", node{kind: iriNode, value: iri}); err != nil {
			return err
		}
	}
	return nil
}

// values expands what a property holds. s is the scope inside the property.
func (x *expander) values(s *scope, key string, v value, at string, free bool) ([]node, error) {
	switch v.kind {
	case kNull:
		x.gap(at, "it is null, which is not signed")
		return nil, nil
	case kArray:
		var out []node
		for _, e := range v.arr {
			if e.kind == kArray {
				return nil, fmt.Errorf("%s: a list in a list is not supported", at)
			}
			n, err := x.values(s, key, e, at, free)
			if err != nil {
				return nil, err
			}
			out = append(out, n...)
		}
		return out, nil
	case kObject:
		// jsonld.js looks the property up again inside its own context, and opens
		// the context it finds there too. CIP-169 has such a term ("value").
		in, err := s.within(key)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		n, err := x.object(in, v.obj, at, free)
		return []node{n}, err
	}
	def, err := s.lookup(key)
	if err != nil {
		return nil, err
	}
	dtype := ""
	if def != nil {
		dtype = def.dtype
	}
	n, err := literal(v, dtype, s.lang)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", at, err)
	}
	return []node{n}, nil
}

func (x *expander) list(items []node) (node, error) {
	next := node{kind: iriNode, value: rdfNS + "nil"}
	for i := len(items) - 1; i >= 0; i-- {
		cell := x.blank()
		if err := x.add(cell, rdfNS+"first", items[i]); err != nil {
			return node{}, err
		}
		if err := x.add(cell, rdfNS+"rest", next); err != nil {
			return node{}, err
		}
		next = cell
	}
	return next, nil
}

// literal is a string, number or boolean as RDF.
func literal(v value, dtype, lang string) (node, error) {
	n := node{kind: literalNode, value: v.str, dtype: dtype}
	native := xsdBoolean
	switch v.kind {
	case kString:
		if dtype == "" {
			n.lang = lang
		}
		return n, nil
	case kBool:
		n.value = strconv.FormatBool(v.b)
	default:
		if dtype == xsdDouble {
			return n, errors.New("a number typed as a double is not supported")
		}
		var err error
		if n.value, native, err = number(v.str); err != nil {
			return n, err
		}
	}
	if dtype == "" {
		n.dtype = native
	}
	return n, nil
}

// number writes a JSON number the way JSON-LD writes a native number: an
// integer in digits, anything else in the canonical form of xsd:double. The
// signing tools read numbers as 64-bit floats; a number that does not survive
// that exactly is refused, not guessed at.
func number(s string) (text, dtype string, err error) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return "", "", fmt.Errorf("the number %s is out of range", clip(s))
	}
	if f == math.Trunc(f) {
		// Above 2^53 only the integers that a float holds exactly, written out.
		if math.Abs(f) >= 1<<53 {
			if digits := strconv.FormatFloat(f, 'f', 0, 64); digits == s && math.Abs(f) < 1e21 {
				return digits, xsdInteger, nil
			}
			return "", "", fmt.Errorf("the number %s is too large to be read the same by every tool", clip(s))
		}
		return strconv.FormatInt(int64(f), 10), xsdInteger, nil
	}
	// 15 digits after the point, halves rounded away from zero in ECMAScript and
	// to even in Go: an exact half is refused.
	exact := strconv.FormatFloat(f, 'E', 800, 64)
	mant, _, _ := strings.Cut(exact, "E")
	if _, frac, _ := strings.Cut(mant, "."); strings.TrimRight(frac[15:], "0") == "5" {
		return "", "", fmt.Errorf("the number %s is not read the same by every tool", clip(s))
	}
	mant, exp, _ := strings.Cut(strconv.FormatFloat(f, 'E', 15, 64), "E")
	mant = strings.TrimRight(mant, "0")
	if strings.HasSuffix(mant, ".") {
		mant += "0"
	}
	e, _ := strconv.Atoi(exp)
	return mant + "E" + strconv.Itoa(e), xsdDouble, nil
}

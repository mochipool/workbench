package cip100

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// scope is one active JSON-LD context: a local context laid over the one it was
// opened in. Nothing is copied, and a term is resolved when it is first used, so
// a scope costs the same however large the contexts are.
type scope struct {
	parent *scope
	local  *object
	depth  int

	lang  string // default language, lower case; empty for none
	vocab string // empty for none

	terms   map[string]*term
	working map[string]bool   // terms being resolved, to refuse a cycle
	scoped  map[string]*scope // the scope each term's own context opens here
}

// term is a resolved term definition.
type term struct {
	iri    string // absolute; empty for a term that is mapped to nothing
	prefix bool   // may be the prefix of a compact IRI
	dtype  string // datatype IRI of a typed value
	list   bool
	ctx    *value // the term's own (property-scoped) context
}

// maxScopes bounds how many contexts lie over each other, so that a look-up is
// cheap. The nesting of a document needs two for each level.
const maxScopes = 3 * MaxDepth

var (
	errRemote = errors.New("the context is a link that spo has no built-in copy of; spo never downloads a context, because its server could change what the signature covers")

	schemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	langRE   = regexp.MustCompile(`^[A-Za-z]{1,8}(-[A-Za-z0-9]{1,8})*$`)
)

// checkIRI accepts an absolute IRI that N-Quads can carry as it is. The
// characters it refuses would end the IRI inside the canonical text, and a
// crafted context could then forge lines the author never signed.
func checkIRI(s string) error {
	if !schemeRE.MatchString(s) {
		return fmt.Errorf("%q is not an absolute IRI", clip(s))
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune("<>\"{}|^`\\", r) || (r >= 0x80 && r < 0xa0) {
			return fmt.Errorf("the IRI %q has a character that is not allowed", clip(s))
		}
	}
	return nil
}

// open lays a context (an object, or a list of them) over s. Links are resolved
// only at the top of the document (see rootScope).
func (s *scope) open(ctx value) (*scope, error) {
	switch ctx.kind {
	case kString:
		return nil, errRemote
	case kArray:
		out := s
		for _, c := range ctx.arr {
			var err error
			if out, err = out.open(c); err != nil {
				return nil, err
			}
		}
		return out, nil
	case kObject:
	default:
		return nil, errors.New("a context is not an object")
	}
	if inner, ok := ctx.obj.get("@context"); ok {
		return s.open(inner) // a context document wraps its context
	}
	n := &scope{parent: s, local: ctx.obj, terms: map[string]*term{}, working: map[string]bool{}, scoped: map[string]*scope{}}
	if s != nil {
		n.lang, n.vocab, n.depth = s.lang, s.vocab, s.depth+1
	}
	if n.depth > maxScopes {
		return nil, errors.New("too many contexts lie over each other")
	}
	for _, k := range ctx.obj.at {
		v := ctx.obj.m[k]
		switch {
		case k == "@version" && v.kind == kNumber && v.str == "1.1":
		case k == "@language" && v.kind == kNull:
			n.lang = ""
		case k == "@language" && v.kind == kString && langRE.MatchString(v.str):
			n.lang = strings.ToLower(v.str)
		case k == "@vocab" && v.kind == kNull:
			n.vocab = ""
		case k == "@vocab" && v.kind == kString:
			iri, err := s.expand(v.str)
			if err != nil {
				return nil, err
			}
			if err := checkIRI(iri); err != nil {
				return nil, fmt.Errorf("@vocab: %w", err)
			}
			n.vocab = iri
		default:
			return nil, fmt.Errorf("the context uses %s in a way spo does not support", clip(k))
		}
	}
	return n, nil
}

// lookup resolves a term; nil when no context defines it.
func (s *scope) lookup(name string) (*term, error) {
	for c := s; c != nil; c = c.parent {
		if raw, ok := c.local.get(name); ok && !strings.HasPrefix(name, "@") {
			if t, ok := c.terms[name]; ok {
				return t, nil
			}
			if c.working[name] {
				return nil, fmt.Errorf("the context defines %q by itself", clip(name))
			}
			c.working[name] = true
			t, err := c.define(name, raw)
			delete(c.working, name)
			if err != nil {
				return nil, fmt.Errorf("the context's term %q: %w", clip(name), err)
			}
			c.terms[name] = t
			return t, nil
		}
	}
	return nil, nil
}

func (s *scope) define(name string, raw value) (*term, error) {
	if strings.ContainsAny(name, ":/") || name == "" {
		return nil, errors.New("a term that looks like an IRI is not supported")
	}
	t := &term{}
	id, simple := raw, true
	if raw.kind == kObject {
		simple = false
		var ok bool
		if id, ok = raw.obj.get("@id"); !ok {
			id = value{kind: kString, str: name}
		}
	}
	switch id.kind {
	case kNull:
		return t, nil
	case kString:
	default:
		return nil, errors.New("not a string or an object")
	}
	switch {
	case strings.HasPrefix(id.str, "@"):
		return nil, fmt.Errorf("another name for %s is not supported in the signed part", clip(id.str))
	case id.str == name && s.vocab == "":
		return nil, errors.New("it has no IRI")
	case id.str == name:
		t.iri = s.vocab + name
	default:
		iri, err := s.expand(id.str)
		if err != nil {
			return nil, err
		}
		t.iri = iri
	}
	if err := checkIRI(t.iri); err != nil {
		return nil, err
	}
	t.prefix = simple && strings.ContainsAny(t.iri[len(t.iri)-1:], ":/?#[]@")
	if raw.kind != kObject {
		return t, nil
	}
	for _, k := range raw.obj.keys {
		v := raw.obj.m[k]
		switch {
		case k == "@id":
		case k == "@type" && v.kind == kString && !strings.HasPrefix(v.str, "@"):
			iri, err := s.expand(v.str)
			if err != nil {
				return nil, err
			}
			if err := checkIRI(iri); err != nil {
				return nil, err
			}
			t.dtype = iri
		case k == "@container":
			if v.kind == kArray && len(v.arr) == 1 {
				v = v.arr[0]
			}
			if v.kind != kString || (v.str != "@set" && v.str != "@list") {
				return nil, errors.New("its @container is not supported")
			}
			t.list = v.str == "@list"
		case k == "@context":
			t.ctx = &v
		default:
			return nil, fmt.Errorf("it uses %s in a way spo does not support", clip(k))
		}
	}
	return t, nil
}

// expand turns a term, a compact IRI or an IRI into an IRI, the way a property
// name is expanded. What no context defines comes back as it is, and is then not
// an absolute IRI; a term mapped to nothing comes back empty.
func (s *scope) expand(v string) (string, error) {
	if strings.HasPrefix(v, "@") {
		return "", fmt.Errorf("%s is not supported in the signed part", clip(v))
	}
	t, err := s.lookup(v)
	if err != nil {
		return "", err
	}
	if t != nil {
		return t.iri, nil
	}
	if prefix, suffix, ok := strings.Cut(v, ":"); ok && prefix != "" {
		if prefix == "_" {
			return "", errors.New("a blank node name is not supported in the signed part")
		}
		if !strings.HasPrefix(suffix, "//") {
			p, err := s.lookup(prefix)
			if err != nil {
				return "", err
			}
			if p != nil && p.prefix {
				return p.iri + suffix, nil
			}
		}
		return v, nil
	}
	if s != nil && s.vocab != "" {
		return s.vocab + v, nil
	}
	return v, nil
}

// within is the scope inside a property: s, with the context of the property's
// term laid over it.
func (s *scope) within(name string) (*scope, error) {
	t, err := s.lookup(name)
	if err != nil || t == nil || t.ctx == nil {
		return s, err
	}
	if c, ok := s.scoped[name]; ok {
		return c, nil
	}
	c, err := s.open(*t.ctx)
	if err != nil {
		return nil, err
	}
	s.scoped[name] = c
	return c, nil
}

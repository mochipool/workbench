package cip100

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds on a document. The largest real one known is under 100 KiB.
const (
	// MaxDocument is the most bytes of a document that are looked at.
	MaxDocument = 1 << 20
	// MaxDepth is the deepest nesting of objects and arrays.
	MaxDepth = 32
)

type kind uint8

const (
	kNull kind = iota
	kBool
	kNumber
	kString
	kArray
	kObject
)

// value is one JSON value. Keys keep their order and are unique.
type value struct {
	kind kind
	str  string // the string, or the number as written
	b    bool
	arr  []value
	obj  *object
}

type object struct {
	keys []string
	at   []string // the keys that start with @
	m    map[string]value
}

func (o *object) get(k string) (value, bool) {
	if o == nil {
		return value{}, false
	}
	v, ok := o.m[k]
	return v, ok
}

// parse reads one JSON document. A duplicate key is refused: parsers differ in
// which one they keep, so the signed value and the shown one could differ.
func parse(doc []byte) (value, error) {
	if len(doc) > MaxDocument {
		return value{}, fmt.Errorf("the document is larger than %d bytes", MaxDocument)
	}
	if !utf8.Valid(doc) {
		return value{}, errors.New("the document is not UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(doc))
	d.UseNumber()
	v, err := parseValue(d, 0)
	if err != nil {
		return value{}, err
	}
	if _, err := d.Token(); err != io.EOF {
		return value{}, errors.New("the document is not one JSON value")
	}
	return v, nil
}

func parseValue(d *json.Decoder, depth int) (value, error) {
	if depth > MaxDepth {
		return value{}, fmt.Errorf("the document is nested deeper than %d", MaxDepth)
	}
	tok, err := d.Token()
	if err != nil {
		return value{}, fmt.Errorf("the document is not JSON: %w", err)
	}
	switch t := tok.(type) {
	case nil:
		return value{kind: kNull}, nil
	case bool:
		return value{kind: kBool, b: t}, nil
	case json.Number:
		return value{kind: kNumber, str: t.String()}, nil
	case string:
		return value{kind: kString, str: t}, nil
	case json.Delim:
		out := value{kind: kArray}
		if t == '{' {
			out = value{kind: kObject, obj: &object{m: map[string]value{}}}
		}
		for d.More() {
			key := ""
			if out.kind == kObject {
				k, err := d.Token()
				if err != nil {
					return value{}, fmt.Errorf("the document is not JSON: %w", err)
				}
				key = k.(string) // the decoder accepts only a string here
				if _, dup := out.obj.m[key]; dup {
					return value{}, fmt.Errorf("the key %q occurs twice in one object", clip(key))
				}
			}
			v, err := parseValue(d, depth+1)
			if err != nil {
				return value{}, err
			}
			if out.kind == kObject {
				out.obj.keys = append(out.obj.keys, key)
				if strings.HasPrefix(key, "@") {
					out.obj.at = append(out.obj.at, key)
				}
				out.obj.m[key] = v
			} else {
				out.arr = append(out.arr, v)
			}
		}
		if _, err := d.Token(); err != nil {
			return value{}, fmt.Errorf("the document is not JSON: %w", err)
		}
		return out, nil
	}
	return value{}, errors.New("the document is not JSON")
}

// clip makes document text fit for a message: short, and on one line.
func clip(s string) string {
	const most = 60
	r := []rune(s[:min(len(s), 4*most+4)])
	tail := ""
	if len(r) > most {
		r, tail = r[:most], "..."
	}
	for i, c := range r {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			r[i] = ' '
		}
	}
	return string(r) + tail
}

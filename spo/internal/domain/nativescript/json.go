package nativescript

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

// FromJSON reads the script file of cardano-cli: the forms `sig`, `all`, `any`,
// `atLeast`, `before` and `after`.
func FromJSON(raw []byte) (Script, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return Script{}, fmt.Errorf("%w: not valid JSON: %v", ErrScript, err)
	}
	return fromJSON(v, 0)
}

func fromJSON(v any, depth int) (Script, error) {
	if depth > MaxDepth {
		return Script{}, fmt.Errorf("%w: nested too deeply", ErrScript)
	}
	o, ok := v.(map[string]any)
	if !ok {
		return Script{}, fmt.Errorf("%w: a script is a JSON object with a type", ErrScript)
	}
	typ, _ := o["type"].(string)
	number := func(field, what string) (uint64, error) {
		n, ok := o[field].(json.Number)
		if !ok {
			return 0, fmt.Errorf("%w: type %s needs %s", ErrScript, typ, what)
		}
		u, err := strconv.ParseUint(n.String(), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%w: %s is not a number for %s", ErrScript, n.String(), field)
		}
		return u, nil
	}
	var s Script
	var err error
	switch typ {
	case "sig":
		h, _ := o["keyHash"].(string)
		k, err := hex.DecodeString(h)
		if err != nil || len(k) != len(s.Key) {
			return Script{}, fmt.Errorf("%w: keyHash must be 56 hex characters", ErrScript)
		}
		copy(s.Key[:], k)
		return s, nil
	case "after", "before":
		s.Kind = After
		if typ == "before" {
			s.Kind = Before
		}
		s.Slot, err = number("slot", "a slot number")
		return s, err
	case "all":
		s.Kind = All
	case "any":
		s.Kind = Any
	case "atLeast":
		s.Kind = AtLeast
	default:
		return Script{}, fmt.Errorf("%w: unknown script type %q", ErrScript, typ)
	}
	l, ok := o["scripts"].([]any)
	if !ok {
		return Script{}, fmt.Errorf("%w: type %s needs a scripts array", ErrScript, typ)
	}
	if s.Kind == AtLeast {
		if s.Required, err = number("required", "required"); err != nil {
			return Script{}, err
		}
	}
	for _, x := range l {
		sub, err := fromJSON(x, depth+1)
		if err != nil {
			return Script{}, err
		}
		s.Subs = append(s.Subs, sub)
	}
	return s, nil
}

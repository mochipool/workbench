package pool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// The operator's side of the descriptor: the template, and the fields the
// operator changes. The rest of the file is written by the generation, the
// registration and the witness collection.

// Placeholder marks a template value the operator must replace.
const Placeholder = "CHANGE-ME"

// marker is the field the template ends its operator part with.
const (
	marker     = "---"
	markerText = "DO NOT EDIT OR DELETE BELOW THIS LINE"
)

// operatorFields are the fields of SPO-Pfiles-OUT-017 the operator edits, in the
// order of the template.
var operatorFields = []string{
	FieldName, FieldOwner, FieldRewards, FieldPledge, FieldCost, FieldMargin, FieldRelays,
	FieldMetaName, FieldMetaDesc, FieldMetaTicker, FieldMetaHomepage, FieldMetaURL, FieldExtendedURL,
}

// OperatorFields are the fields of the template, in its order.
func OperatorFields() []string { return slices.Clone(operatorFields) }

// EditableFields are the fields Edit changes: the operator's without the name,
// which is the pool's.
func EditableFields() []string { return slices.Clone(operatorFields[1:]) }

// ErrCollectionOpen: a signing session is open for the pool, whose transaction
// was made from the descriptor as it is.
var ErrCollectionOpen = errors.New("a witness collection is open for this pool: its transaction is fixed, so the descriptor is not changed now")

// NewDescriptor is the template SPO-05a-IF-003 writes: placeholders in the
// operator's fields, and the marker.
//
// spec: SPO-05a-IF-003
func NewDescriptor(name string) *Descriptor {
	d := &Descriptor{doc: newODoc()}
	for _, f := range []struct {
		key string
		val any
	}{
		{FieldName, name},
		{FieldOwner, []map[string]string{{"ownerName": Placeholder + "-owner", "ownerWitness": "local"}}},
		{FieldRewards, Placeholder + "-reward"},
		{FieldPledge, "100000000000"},
		{FieldCost, "10000000000"},
		{FieldMargin, "0.10"},
		{FieldRelays, []map[string]string{{"relayType": "DNS", "relayEntry": "relay." + Placeholder + ".example", "relayPort": "3001"}}},
		{FieldMetaName, Placeholder + " pool name"},
		{FieldMetaDesc, Placeholder + " pool description"},
		{FieldMetaTicker, Placeholder},
		{FieldMetaHomepage, "https://" + Placeholder + ".example/"},
		{FieldMetaURL, "https://" + Placeholder + ".example/" + name + ".metadata.json"},
		{FieldExtendedURL, ""},
		{marker, markerText},
	} {
		d.doc.setAny(f.key, f.val)
	}
	return d
}

// Edit sets one operator field to value as the operator writes it: poolOwner is
// NAME[:WITNESS],... and poolRelays TYPE:ENTRY:PORT,.... A field that is there
// keeps its place, a new one goes before the marker, else last. A refusal changes
// nothing.
//
// spec: SPO-Xparty-INV-403
func (d *Descriptor) Edit(field, value string) error {
	if d.Has(FieldRegWitness) {
		return ErrCollectionOpen
	}
	v, err := fieldValue(field, value)
	if err != nil {
		return err
	}
	_, there := d.doc.vals[field]
	d.doc.set(field, v)
	if at := slices.Index(d.doc.keys, marker); !there && at >= 0 {
		last := len(d.doc.keys) - 1
		d.doc.keys = slices.Insert(d.doc.keys[:last:last], at, field)
	}
	return nil
}

// Placeholders names the operator fields that still hold a template placeholder.
func (d *Descriptor) Placeholders() (out []string) {
	for _, k := range d.doc.keys {
		if slices.Contains(operatorFields, k) && bytes.Contains(d.doc.vals[k], []byte(Placeholder)) {
			out = append(out, k)
		}
	}
	return out
}

// CheckEdited is Check for a descriptor with no placeholder left. The minimum
// pool cost is a chain parameter, so it is not checked here (the generation of the
// certificate does).
func (d *Descriptor) CheckEdited() error {
	if len(d.Placeholders()) > 0 {
		return nil
	}
	_, err := d.Check(0, Choices{})
	return err
}

// Without is a copy that lacks the field.
func (d *Descriptor) Without(field string) *Descriptor {
	c := d.Clone()
	c.doc.del(field)
	return c
}

func plainName(kind, s string) error {
	if s == "" || strings.ContainsAny(s, "/\\:, ") {
		return fmt.Errorf("%s %q must be a plain name (no directory part, colon, comma or space)", kind, s)
	}
	return nil
}

func urlField(name, v string, empty bool) error {
	if v == "" && empty {
		return nil
	}
	if !strings.HasPrefix(v, "https://") && !strings.HasPrefix(v, "http://") {
		return fmt.Errorf("%s must be an http(s) URL", name)
	}
	if utf8.RuneCountInString(v) > MaxMetaURL {
		return fmt.Errorf("%s is longer than %d characters", name, MaxMetaURL)
	}
	return nil
}

// parseOwners reads `NAME[:WITNESS],...`; the witness is "local" unless
// another word is given, conventionally "external" (SPO-05a-OUT-005).
func parseOwners(v string) (json.RawMessage, error) {
	type owner struct {
		Name    string `json:"ownerName"`
		Witness string `json:"ownerWitness"`
	}
	var out []owner
	seen := map[string]bool{}
	for _, e := range strings.Split(v, ",") {
		name, wit, _ := strings.Cut(strings.TrimSpace(e), ":")
		if err := plainName("an owner name", name); err != nil {
			return nil, err
		}
		if seen[name] {
			return nil, fmt.Errorf("the owner %q is listed twice", name)
		}
		seen[name] = true
		if wit == "" {
			wit = "local"
		}
		if err := plainName("an owner witness", wit); err != nil {
			return nil, err
		}
		out = append(out, owner{name, wit})
	}
	return marshalNoEscape(out)
}

// readRelay reads `TYPE:ENTRY:PORT`. The entry may itself hold colons (an
// IPv6 address): the type is up to the first colon, the port after the last.
// SRV relays carry no port: `SRV:ENTRY`.
func readRelay(v string) (DescriptorRelay, error) {
	t, rest, ok := strings.Cut(strings.TrimSpace(v), ":")
	if !ok || t == "" || rest == "" {
		return DescriptorRelay{}, fmt.Errorf("a relay is TYPE:ENTRY:PORT (SRV: TYPE:ENTRY), got %q", v)
	}
	r := DescriptorRelay{Type: t, Entry: rest}
	if u := strings.ToUpper(t); u != "SRV" && u != "MULTISRV" {
		i := strings.LastIndex(rest, ":")
		if i < 0 {
			return DescriptorRelay{}, fmt.Errorf("a %s relay needs a port: %s:ENTRY:PORT", t, t)
		}
		r.Entry, r.Port = rest[:i], rest[i+1:]
	}
	if _, err := ParseRelay(r); err != nil {
		return DescriptorRelay{}, err
	}
	return r, nil
}

func relaysJSON(rs []DescriptorRelay) (json.RawMessage, error) {
	var parsed []Relay
	type relay struct {
		Type  string `json:"relayType"`
		Entry string `json:"relayEntry"`
		Port  string `json:"relayPort"`
	}
	var out []relay
	for _, r := range rs {
		p, err := ParseRelay(r)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, p)
		out = append(out, relay{r.Type, r.Entry, r.Port})
	}
	if err := CheckRelays(parsed); err != nil {
		return nil, err
	}
	return marshalNoEscape(out)
}

func parseRelays(v string) (json.RawMessage, error) {
	var rs []DescriptorRelay
	for _, e := range strings.Split(v, ",") {
		r, err := readRelay(e)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	return relaysJSON(rs)
}

// fieldValue validates one operator field and returns its JSON value.
func fieldValue(key, v string) (json.RawMessage, error) {
	switch key {
	case FieldOwner:
		return parseOwners(v)
	case FieldRelays:
		return parseRelays(v)
	case FieldRewards:
		if err := plainName("the reward account", v); err != nil {
			return nil, err
		}
	case FieldPledge, FieldCost:
		if _, err := ParseLovelace(v); err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
	case FieldMargin:
		if _, err := ParseMargin(v); err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
	case FieldMetaName:
		if n := utf8.RuneCountInString(v); n == 0 || n > MaxMetaName {
			return nil, fmt.Errorf("%s must be 1 to %d characters", key, MaxMetaName)
		}
	case FieldMetaDesc:
		if n := utf8.RuneCountInString(v); n == 0 || n > MaxMetaDescription {
			return nil, fmt.Errorf("%s must be 1 to %d characters", key, MaxMetaDescription)
		}
	case FieldMetaTicker:
		if n := utf8.RuneCountInString(v); n < 3 || n > 5 || SanitizeTicker(v) != v {
			return nil, fmt.Errorf("%s must be 3 to 5 letters or digits", key)
		}
	case FieldMetaHomepage, FieldMetaURL:
		if err := urlField(key, v, false); err != nil {
			return nil, err
		}
	case FieldExtendedURL:
		if err := urlField(key, v, true); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%q is not a field you set; the operator fields are: %s", key, strings.Join(EditableFields(), ", "))
	}
	return marshalNoEscape(v)
}
